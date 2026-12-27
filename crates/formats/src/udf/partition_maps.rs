use debar_platform::input::InputError;
use sha2::{Digest as _, Sha256};

use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::iso_9660::structures_used::{StructureRead, StructuresUsed};
use crate::iso_9660::volume::Volume;
use crate::iso_9660::volume_listing::LeftUnread;
use crate::little_endian::Fields;
use crate::object::Object;
use crate::udf::descriptor_tags::{TAG_BYTES, Tag, units_to_check};
use crate::udf::entry_contents::{ContentOf, contents_of_an_entry};
use crate::udf::extents::{Extents, ReadHere};
use crate::udf::file_entries::{FileEntry, Form, Place, VIRTUAL_TABLE};
use crate::udf::partitions::{
    Mapping, Partition, Partitions, SparedPacket, SparedPackets, VirtualTable,
};
use crate::udf::readings::{NthReading, Reading, Thing};
use crate::udf::volume_descriptors::{Sequence, VolumeDescribed};

const STATED_LENGTH_AT: usize = 1;
const BY_NUMBER: u8 = 1;
const BY_NUMBER_BYTES: usize = 6;
const NUMBER_AT: usize = 4;
const BY_NAME: u8 = 2;
const BY_NAME_BYTES: usize = 64;
const NAME: std::ops::Range<usize> = 5..28;
const NUMBER_IN_A_NAMED_MAP_AT: usize = 38;
const REVISION_AT: usize = 28;
const SECOND_REVISION: u16 = 0x0200;
const VIRTUAL: &[u8] = b"*UDF Virtual Partition";
const SPARABLE: &[u8] = b"*UDF Sparable Partition";
const METADATA: &[u8] = b"*UDF Metadata Partition";
const PACKET_BLOCKS_AT: usize = 40;
const TABLES_AT: usize = 42;
const TABLE_ADDRESSES_AT: usize = 48;
const MOST_TABLES: usize = 4;
const BITMAP_OF_THE_METADATA_AT: usize = 48;
const METADATA_FILES_AT: [usize; 2] = [40, 44];
const SPARING_TABLE: &[u8] = b"*UDF Sparing Table";
const TABLE_NAME_AT: usize = 17;
const SPARED_COUNT_AT: usize = 48;
const FIRST_SPARED_AT: usize = 56;
const FIRST_SPARED_FROM_THE_TABLE: u64 = 56;
const SPARED_BYTES: u64 = 8;
const SPARED_READ_AT_ONCE_BYTES: usize = 512;
const SPARED_ENTRY_BYTES: usize = 8;
const NOT_SPARED: u32 = 0xffff_fff0;
const NOT_IN_USE: u32 = u32::MAX;
const FIRST_REVISION_NAME: &[u8] = b"*UDF Virtual Alloc Tbl";
const FIRST_REVISION_TRAILER_BYTES: u64 = 36;
const BEFORE_IN_THE_TRAILER: usize = 32;
const BEFORE_IN_THE_HEADER: usize = 132;
const HEADER_BYTES_READ: usize = 136;
const ENTRY_BYTES: u64 = 4;
const NO_TABLE_BEFORE: u32 = u32::MAX;
const NO_MIRROR: u32 = u32::MAX;
const BLOCKS_FROM_THE_END_A_TABLE_MAY_LIE_AT: [u64; 10] =
    [0, 1, 2, 3, 150, 151, 152, 153, 154, 155];
const UNITS_FOR_A_SPARED_PACKET: u64 = 8;
const UNITS_FOR_A_MAP: u64 = 16;
const UNITS_FOR_A_MAP_PASSED: u64 = 2;
const BYTES_OF_MAPS_FOR_A_UNIT: usize = 2;

pub type VolumeDigest = [u8; 32];

pub struct PartitionsMapped {
    pub partitions: Partitions,
    pub table_before: Option<u32>,
    pub told_apart: VolumeDigest,
    pub left_to_another_reading: Option<NthReading>,
    pub kept_beside: ChargedList<KeptBeside>,
}

pub enum KeptBeside {
    ATable(Extents),
    ABitmapOf { partition: u16, bitmap: Extents },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableWanted {
    TheLastOne,
    At(u32),
}

pub struct MapsRead<'r, 'o> {
    pub sequence: &'r Sequence,
    pub described: &'r VolumeDescribed,
    pub reading: Reading,
    pub volume: &'r Volume,
    pub object: &'r Object<'o>,
    pub memory: &'r BoundedMemory,
    pub left: &'r mut LeftUnread,
    pub used: &'r StructuresUsed,
    pub kept_beside: ChargedList<KeptBeside>,
}

struct SparingTable {
    table: Vec<u8>,
    _room: ChargedRoom,
}

struct FileFound {
    lies_in: Place,
    structure: StructureRead<'static>,
    entry: FileEntry,
    contents: Extents,
    is_read_by_every_system: bool,
}

struct MapStored<'m> {
    nth: usize,
    stored: &'m [u8],
    every_map: &'m [u8],
}

#[derive(Clone, Copy)]
struct TableShape {
    first_entry_at: u64,
    entries: u64,
    before: u32,
}

struct TableFound {
    table: VirtualTable,
    before: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TablePlace {
    lies_at: u32,
    before: u32,
}

impl MapsRead<'_, '_> {
    pub fn mapped(&mut self, wanted: TableWanted) -> Result<Option<PartitionsMapped>, InputError> {
        let length = self.described.maps_length;
        let units = length.div_ceil(BYTES_OF_MAPS_FOR_A_UNIT);
        self.object
            .work()
            .charge_within_the_budget(u64::try_from(units).unwrap_or(u64::MAX))?;
        let Some(_room) = self
            .memory
            .room_for(u64::try_from(length).unwrap_or(u64::MAX))
        else {
            self.left.for_want_of_room = true;
            return Ok(None);
        };
        let mut stored = vec![0u8; length];
        let maps = stored.as_mut_slice();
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
        let mut nth = 0usize;
        let mut left: &[u8] = maps;
        while !left.is_empty() {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_MAP)?;
            let map = match next_map_in(left) {
                NextMap::Map {
                    map,
                    rest,
                    is_as_long_as_it_says,
                } => {
                    self.left.something_was_damaged |= !is_as_long_as_it_says;
                    left = rest;
                    map
                }
                NextMap::OfAnUnknownKind => {
                    self.left.something_is_not_built = true;
                    break;
                }
                NextMap::CutShort => {
                    self.left.something_was_damaged = true;
                    break;
                }
            };
            let map = MapStored {
                nth,
                stored: map,
                every_map: maps,
            };
            nth = nth.saturating_add(1);
            let Some(partition) = self.partition_of(&map, wanted, &mut table)? else {
                return Ok(None);
            };
            told_apart.update(partition.starts_at.to_le_bytes());
            if let Mapping::InAMetadataFile(metadata) = &partition.mapping {
                self.object
                    .work()
                    .charge_within_the_budget(metadata.units_to_tell_apart())?;
                metadata.tell_apart(&mut told_apart);
            }
            if !partitions.pushed(partition) {
                self.left.for_want_of_room = true;
                break;
            }
        }
        told_apart.update(table.map_or(0, |table| table.lies_at).to_le_bytes());
        let left = self.reading.left();
        self.left.something_was_damaged |= left.some_can_only_be_named;
        Ok(Some(PartitionsMapped {
            partitions,
            table_before: table
                .map(|table: TablePlace| table.before)
                .filter(|before| *before != NO_TABLE_BEFORE),
            told_apart: told_apart.finalize().into(),
            left_to_another_reading: left.to_another_one,
            kept_beside: std::mem::replace(&mut self.kept_beside, ChargedList::within(self.memory)),
        }))
    }

    fn partition_of(
        &mut self,
        &MapStored {
            nth,
            stored: map,
            every_map,
        }: &MapStored<'_>,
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
        let numbered = self.sequence.partitions_numbered(number);
        let taken = self
            .reading
            .taken(Thing::Partition { number }, numbered.iter());
        let Some(described) = taken else {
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
            Mapping::WithSparedPackets(self.spared_packets(map, starts_at)?)
        } else if name.starts_with(VIRTUAL) {
            let revision = fields.u16_at(REVISION_AT);
            let tables = self.virtual_tables(starts_at, revision, wanted)?;
            let taken = self.reading.taken(
                Thing::VirtualTableIn { partition: number },
                tables.into_iter(),
            );
            match (taken, wanted) {
                (Some((lies_at, found)), TableWanted::TheLastOne | TableWanted::At(_)) => {
                    let place = TablePlace {
                        lies_at,
                        before: found.before,
                    };
                    let of_another_map = table.replace(place);
                    self.left.something_was_damaged |=
                        of_another_map.is_some_and(|other| other != place);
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
            let maps_passed = u64::try_from(every_map.len() / BY_NUMBER_BYTES).unwrap_or(u64::MAX);
            self.object.work().charge_within_the_budget(
                maps_passed
                    .saturating_mul(UNITS_FOR_A_MAP_PASSED)
                    .saturating_add(UNITS_FOR_A_MAP_PASSED),
            )?;
            let maps_beneath = MapsOfOnePartition::of(every_map, number);
            self.left.something_was_damaged |= maps_beneath.some_differ;
            let beneath = match maps_beneath.sparable {
                Some(sparable) => {
                    Mapping::WithSparedPackets(self.spared_packets(sparable, starts_at)?)
                }
                None => Mapping::InOrder,
            };
            let files = self.metadata_files(
                map,
                u16::try_from(nth).unwrap_or(u16::MAX),
                Partition {
                    starts_at,
                    mapping: beneath,
                },
            )?;
            self.reading
                .taken(Thing::MetadataFileOfAMap { nth }, files.into_iter())
                .map_or(Mapping::Unreadable, Mapping::InAMetadataFile)
        } else {
            self.left.something_is_not_built = true;
            Mapping::Unreadable
        };
        Ok(Some(Partition { starts_at, mapping }))
    }

    fn spared_packets(&mut self, map: &[u8], home: u64) -> Result<SparedPackets, InputError> {
        let fields = Fields::of(map);
        let tables = usize::from(map.get(TABLES_AT).copied().unwrap_or(0)).min(MOST_TABLES);
        let packet_blocks = u64::from(fields.u16_at(PACKET_BLOCKS_AT));
        let mut taken: Option<SparedPackets> = None;
        let mut not_read_by_every_system = None;
        for nth in 0..tables {
            let sector = fields.u32_at(TABLE_ADDRESSES_AT.saturating_add(nth.saturating_mul(4)));
            let address = u64::from(sector).saturating_mul(self.sequence.sector_bytes);
            let Some(SparingTable { table, .. }) = &self.sparing_table_at(address)? else {
                self.left.something_was_damaged |= !self.left.for_want_of_room;
                continue;
            };
            let packets = self.packets_spared_by(address, table, home, packet_blocks)?;
            self.used.read(
                head_of_a_sparing_table(table),
                address,
                self.volume,
                self.object,
            )?;
            if !Tag::of(table).belongs_at(u64::from(sector))
                || length_of_a_sparing_table(table) > self.described.block_bytes
            {
                self.left.something_was_damaged = true;
                not_read_by_every_system.get_or_insert(packets);
            } else if let Some(first) = &taken {
                self.left.something_was_damaged |=
                    first.in_order.as_slice() != packets.in_order.as_slice();
            } else {
                taken = Some(packets);
            }
        }
        Ok(taken
            .or(not_read_by_every_system)
            .unwrap_or_else(|| SparedPackets::none(self.memory)))
    }

    fn sparing_table_at(&mut self, address: u64) -> Result<Option<SparingTable>, InputError> {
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
            .charge_within_the_budget(units_to_check(length).saturating_mul(2))?;
        let Some(room) = self
            .memory
            .room_for(u64::try_from(length).unwrap_or(u64::MAX))
        else {
            self.left.for_want_of_room = true;
            return Ok(None);
        };
        let mut table = vec![0u8; length];
        let is_there = self
            .volume
            .read_at_the_address(address, &mut table, self.object)?;
        let is_one = is_there
            && Tag::of(&table).is_sound()
            && table
                .get(TABLE_NAME_AT..)
                .is_some_and(|name| name.starts_with(SPARING_TABLE));
        Ok(is_one.then_some(SparingTable { table, _room: room }))
    }

    fn packets_spared_by(
        &mut self,
        address: u64,
        head: &[u8],
        home: u64,
        packet_blocks: u64,
    ) -> Result<SparedPackets, InputError> {
        let mut spared = SparedPackets::none(self.memory);
        spared.packet_blocks = packet_blocks;
        let count = u64::from(Fields::of(head).u16_at(SPARED_COUNT_AT));
        let mut before = None;
        let entries_at = address.saturating_add(FIRST_SPARED_FROM_THE_TABLE);
        let mut some = [0u8; SPARED_READ_AT_ONCE_BYTES];
        let mut there: &[u8] = &[];
        for nth in 0..count {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_SPARED_PACKET)?;
            if there.is_empty() {
                let left = count.saturating_sub(nth).saturating_mul(SPARED_BYTES);
                let wanted = usize::try_from(left).unwrap_or(usize::MAX).min(some.len());
                let some_at = entries_at.saturating_add(nth.saturating_mul(SPARED_BYTES));
                there = self.volume.read_what_is_there(
                    some_at,
                    some.get_mut(..wanted).unwrap_or_default(),
                    self.object,
                )?;
                self.used.read(
                    self.entries_of_packets_there(there, home, packet_blocks),
                    some_at,
                    self.volume,
                    self.object,
                )?;
            }
            let Some((entry, rest)) = there.split_first_chunk::<8>() else {
                self.left.something_was_damaged = true;
                break;
            };
            there = rest;
            let fields = Fields::of(entry);
            let first_block = fields.u32_at(0);
            let follows = before.is_none_or(|before| before < first_block);
            before = Some(first_block);
            if first_block >= NOT_SPARED {
                continue;
            }
            self.left.something_was_damaged |= !follows;
            if u64::from(first_block).checked_rem(packet_blocks) != Some(0) {
                self.left.something_was_damaged = true;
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
        Ok(spared)
    }

    fn entries_of_packets_there<'b>(
        &self,
        entries: &'b [u8],
        home: u64,
        packet_blocks: u64,
    ) -> StructureRead<'b> {
        let packet_bytes = packet_blocks.saturating_mul(self.described.block_bytes);
        let is_there = |address: u64| {
            self.volume
                .holds(address.saturating_add(packet_bytes.saturating_sub(1)))
        };
        let mut structure = StructureRead::of(entries);
        for (nth, entry) in entries
            .as_chunks::<SPARED_ENTRY_BYTES>()
            .0
            .iter()
            .enumerate()
        {
            let fields = Fields::of(entry);
            let first_block = fields.u32_at(0);
            let lies_at = u64::from(fields.u32_at(4)).saturating_mul(self.sequence.sector_bytes);
            let its_home = home
                .saturating_add(u64::from(first_block).saturating_mul(self.described.block_bytes));
            let is_known = [NOT_SPARED, NOT_IN_USE].contains(&first_block) || is_there(its_home);
            if is_known && is_there(lies_at) {
                let starts_at = nth.saturating_mul(SPARED_ENTRY_BYTES);
                structure.used(starts_at..starts_at.saturating_add(SPARED_ENTRY_BYTES));
            }
        }
        structure
    }

    fn metadata_files(
        &mut self,
        map: &[u8],
        nth: u16,
        beneath: Partition,
    ) -> Result<Vec<Extents>, InputError> {
        let mut only = Partitions::within(self.memory, self.described.block_bytes);
        self.left.for_want_of_room |= !only.pushed(beneath);
        let mut every_system_reads: Vec<Extents> = Vec::new();
        let mut others: Vec<Extents> = Vec::new();
        for at in METADATA_FILES_AT {
            let block = Fields::of(map).u32_at(at);
            if block == NO_MIRROR && at != METADATA_FILES_AT[0] {
                continue;
            }
            let Some(found) = self.file_at(block, &only)? else {
                self.left.something_was_damaged = true;
                continue;
            };
            only.read(
                found.structure,
                found.lies_in,
                self.volume,
                self.used,
                self.object,
            )?;
            let is_as_it_ought_to_be = found.is_read_by_every_system
                && found.entry.form == Form::Short
                && !found.entry.is_followed_by_a_later_one;
            self.left.something_was_damaged |= !is_as_it_ought_to_be;
            if every_system_reads
                .iter()
                .chain(&others)
                .any(|known| known.are_those_of(&found.contents))
            {
                continue;
            }
            if is_as_it_ought_to_be {
                every_system_reads.push(found.contents);
            } else {
                others.push(found.contents);
            }
        }
        every_system_reads.append(&mut others);
        let bitmap_at = Fields::of(map).u32_at(BITMAP_OF_THE_METADATA_AT);
        if bitmap_at != NO_MIRROR
            && let Some(found) = self.file_at(bitmap_at, &only)?
        {
            only.read(
                found.structure,
                found.lies_in,
                self.volume,
                self.used,
                self.object,
            )?;
            self.left.for_want_of_room |= !self.kept_beside.pushed(KeptBeside::ABitmapOf {
                partition: nth,
                bitmap: found.contents,
            });
        }
        Ok(every_system_reads)
    }

    fn file_at(&mut self, block: u32, only: &Partitions) -> Result<Option<FileFound>, InputError> {
        let block_bytes = self.described.block_bytes;
        let mut stored = vec![0u8; usize::try_from(block_bytes).unwrap_or(0)];
        let place = Place {
            block,
            partition: 0,
        };
        if only.read_a_block(place, &mut stored, self.volume, self.object)? != ReadHere::Whole {
            return Ok(None);
        }
        self.object
            .work()
            .charge_within_the_budget(units_to_check(stored.len()))?;
        let tag = Tag::of(&stored);
        let Some(entry) = FileEntry::of(tag.identifier, &stored).filter(|_| tag.is_sound()) else {
            return Ok(None);
        };
        let mut structure = entry.structure_read(&stored);
        let contents = contents_of_an_entry(
            &ContentOf {
                entry: &entry,
                stored: &stored,
                lies_in: place,
                every_partition_is: Some(0),
                used: self.used,
            },
            &mut structure,
            only,
            self.volume,
            self.object,
            self.memory,
            self.left,
        )?;
        Ok(contents.map(|contents| FileFound {
            lies_in: place,
            structure: structure.kept(),
            is_read_by_every_system: tag.belongs_at(u64::from(block)),
            entry,
            contents: contents.whole,
        }))
    }

    fn virtual_tables(
        &mut self,
        starts_at: u64,
        revision: u16,
        wanted: TableWanted,
    ) -> Result<Vec<(u32, TableFound)>, InputError> {
        let block_bytes = self.described.block_bytes;
        let candidates = match wanted {
            TableWanted::At(block) => std::array::from_fn(|nth| (nth == 0).then_some(block)),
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
        let mut only = Partitions::within(self.memory, block_bytes);
        self.left.for_want_of_room |= !only.pushed(Partition {
            starts_at,
            mapping: Mapping::InOrder,
        });
        let has_a_header = revision >= SECOND_REVISION;
        let mut every_system_reads = Vec::new();
        let mut others = Vec::new();
        for block in candidates.into_iter().flatten() {
            let Some(found) = self.file_at(block, &only)? else {
                continue;
            };
            let is_stated_to_be_a_table = found.entry.kind == VIRTUAL_TABLE;
            let as_stated = self.shape_of_a_table_in(&found.contents, has_a_header)?;
            let is_the_one_meant = found.is_read_by_every_system
                && is_stated_to_be_a_table == has_a_header
                && as_stated.is_some();
            let shape = match as_stated {
                Some(shape) => Some(shape),
                None => self.shape_of_a_table_in(&found.contents, !has_a_header)?,
            };
            if !is_the_one_meant {
                let is_a_table = is_stated_to_be_a_table || (!has_a_header && as_stated.is_some());
                if !is_a_table && !every_system_reads.is_empty() {
                    continue;
                }
                self.left.something_was_damaged = true;
            }
            let Some(shape) = shape else {
                continue;
            };
            only.read(
                found.structure,
                found.lies_in,
                self.volume,
                self.used,
                self.object,
            )?;
            match found
                .contents
                .as_far_as(found.contents.length(), self.memory)
            {
                Some(table) => {
                    self.left.for_want_of_room |=
                        !self.kept_beside.pushed(KeptBeside::ATable(table));
                }
                None => self.left.for_want_of_room = true,
            }
            let table = TableFound {
                before: shape.before,
                table: VirtualTable {
                    table: found.contents,
                    first_entry_at: shape.first_entry_at,
                    entries: shape.entries,
                },
            };
            if is_the_one_meant {
                every_system_reads.push((block, table));
            } else {
                others.push((block, table));
            }
        }
        every_system_reads.append(&mut others);
        Ok(every_system_reads)
    }

    fn shape_of_a_table_in(
        &self,
        table: &Extents,
        has_a_header: bool,
    ) -> Result<Option<TableShape>, InputError> {
        let length = table.length();
        if has_a_header {
            let mut header = [0u8; HEADER_BYTES_READ];
            if table.read_at(0, &mut header, self.volume, self.object)? != ReadHere::Whole {
                return Ok(None);
            }
            let fields = Fields::of(&header);
            let first_entry_at = u64::from(fields.u16_at(0));
            return Ok(Some(TableShape {
                before: fields.u32_at(BEFORE_IN_THE_HEADER),
                entries: length.saturating_sub(first_entry_at) / ENTRY_BYTES,
                first_entry_at,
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
        Ok((read == ReadHere::Whole && is_one).then(|| TableShape {
            before: Fields::of(&trailer).u32_at(BEFORE_IN_THE_TRAILER),
            entries: trailer_at / ENTRY_BYTES,
            first_entry_at: 0,
        }))
    }
}

fn head_of_a_sparing_table(table: &[u8]) -> StructureRead<'_> {
    StructureRead::of(table.get(..FIRST_SPARED_AT).unwrap_or_default()).using(0..FIRST_SPARED_AT)
}

fn length_of_a_sparing_table(table: &[u8]) -> u64 {
    u64::from(Fields::of(table).u16_at(SPARED_COUNT_AT))
        .saturating_mul(SPARED_BYTES)
        .saturating_add(FIRST_SPARED_FROM_THE_TABLE)
}

enum NextMap<'m> {
    Map {
        map: &'m [u8],
        rest: &'m [u8],
        is_as_long_as_it_says: bool,
    },
    OfAnUnknownKind,
    CutShort,
}

fn next_map_in(maps: &[u8]) -> NextMap<'_> {
    let length = match maps.first() {
        Some(&BY_NUMBER) => BY_NUMBER_BYTES,
        Some(&BY_NAME) => BY_NAME_BYTES,
        Some(_) => return NextMap::OfAnUnknownKind,
        None => return NextMap::CutShort,
    };
    let stated = maps
        .get(STATED_LENGTH_AT)
        .map_or(length, |stated| usize::from(*stated));
    maps.get(..length)
        .map_or(NextMap::CutShort, |map| NextMap::Map {
            map,
            rest: maps.get(stated.max(length)..).unwrap_or_default(),
            is_as_long_as_it_says: stated == length,
        })
}

struct MapsOfOnePartition<'m> {
    sparable: Option<&'m [u8]>,
    some_differ: bool,
}

impl<'m> MapsOfOnePartition<'m> {
    fn of(maps: &'m [u8], number: u16) -> Self {
        let mut found = Self {
            sparable: None,
            some_differ: false,
        };
        let mut is_mapped_in_order = false;
        let mut left = maps;
        while let NextMap::Map { map, rest, .. } = next_map_in(left) {
            left = rest;
            let is_named = map.first() == Some(&BY_NAME);
            let is_sparable =
                is_named && map.get(NAME).is_some_and(|name| name.starts_with(SPARABLE));
            let number_at = if is_named {
                NUMBER_IN_A_NAMED_MAP_AT
            } else {
                NUMBER_AT
            };
            if Fields::of(map).u16_at(number_at) != number {
                continue;
            }
            is_mapped_in_order |= !is_named;
            if is_sparable {
                let first = *found.sparable.get_or_insert(map);
                found.some_differ |= first != map;
            }
        }
        found.some_differ |= is_mapped_in_order && found.sparable.is_some();
        found
    }
}
