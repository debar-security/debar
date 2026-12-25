use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::structures_used::StructuresUsed;
use crate::iso_9660::volume::Volume;
use crate::object::Object;
use crate::udf::extents::{Content, Extent, Extents, ReadHere};
use crate::udf::file_entries::Place;

const UNITS_FOR_AN_EXTENT: u64 = 20;
const VIRTUAL_ENTRY_BYTES: u64 = 4;
const NOWHERE: u32 = u32::MAX;

pub struct Partition {
    pub starts_at: u64,
    pub mapping: Mapping,
}

pub struct Partitions {
    in_order: ChargedList<Partition>,
    block_bytes: u64,
}

pub enum Mapping {
    InOrder,
    WithSparedPackets(SparedPackets),
    ByAVirtualTable(VirtualTable),
    InAMetadataFile(Extents),
    Unreadable,
}

pub struct SparedPackets {
    pub packet_blocks: u64,
    pub in_order: ChargedList<SparedPacket>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparedPacket {
    pub first_block: u64,
    pub lies_at: u64,
}

pub struct VirtualTable {
    pub table: Extents,
    pub first_entry_at: u64,
    pub entries: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replaced {
    At(Extent),
    NoMoreInThePartition,
    NoSuchPartition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StretchOfBlocks {
    pub block: u32,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed {
    Whole,
    SomeIsMissing,
    NoRoom,
}

struct Placing<'p, 'o> {
    volume: &'p Volume,
    object: &'p Object<'o>,
    into: &'p mut Extents,
    placed: Placed,
}

impl Placing<'_, '_> {
    fn add(&mut self, content: Content, length: u64) -> Result<(), InputError> {
        self.object
            .work()
            .charge_within_the_budget(UNITS_FOR_AN_EXTENT)?;
        let there = match content {
            Content::StoredAt(address) => self
                .volume
                .run_from(address, length)
                .length_before(self.volume.object_length),
            Content::Unwritten => length,
            Content::Missing => 0,
        };
        let missing = length.saturating_sub(there);
        if missing > 0 && self.placed == Placed::Whole {
            self.placed = Placed::SomeIsMissing;
        }
        let has_room = self.into.read_on_in(Extent {
            content,
            length: there,
        }) && self.into.read_on_in(Extent {
            content: Content::Missing,
            length: missing,
        });
        if !has_room {
            self.placed = Placed::NoRoom;
        }
        Ok(())
    }
}

impl Partitions {
    pub fn within(memory: &BoundedMemory, block_bytes: u64) -> Self {
        Self {
            in_order: ChargedList::within(memory),
            block_bytes,
        }
    }

    #[must_use]
    pub fn pushed(&mut self, partition: Partition) -> bool {
        self.in_order.pushed(partition)
    }

    pub const fn block_bytes(&self) -> u64 {
        self.block_bytes
    }

    pub fn count(&self) -> u64 {
        u64::try_from(self.in_order.len()).unwrap_or(u64::MAX)
    }

    pub fn replaced_packet(&self, partition: usize, nth: usize) -> Replaced {
        let Some(partition) = self.in_order.as_slice().get(partition) else {
            return Replaced::NoSuchPartition;
        };
        let Mapping::WithSparedPackets(packets) = &partition.mapping else {
            return Replaced::NoMoreInThePartition;
        };
        packets
            .in_order
            .as_slice()
            .get(nth)
            .map_or(Replaced::NoMoreInThePartition, |packet| {
                Replaced::At(Extent {
                    content: Content::StoredAt(
                        partition
                            .starts_at
                            .saturating_add(packet.first_block.saturating_mul(self.block_bytes)),
                    ),
                    length: packets.packet_blocks.saturating_mul(self.block_bytes),
                })
            })
    }

    pub fn nth_that_starts_at(&self, address: u64) -> Option<u16> {
        self.in_order
            .as_slice()
            .iter()
            .position(|partition| {
                partition.starts_at == address
                    && matches!(
                        partition.mapping,
                        Mapping::InOrder | Mapping::WithSparedPackets(_)
                    )
            })
            .and_then(|nth| u16::try_from(nth).ok())
    }

    pub fn was_used(
        &self,
        place: Place,
        bytes: std::ops::Range<usize>,
        volume: &Volume,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let Some(partition) = self.in_order.as_slice().get(usize::from(place.partition)) else {
            return Ok(());
        };
        let starts_at = u64::from(place.block).saturating_mul(self.block_bytes);
        let as_position =
            |within: usize| starts_at.saturating_add(u64::try_from(within).unwrap_or(u64::MAX));
        let (mut position, end) = (as_position(bytes.start), as_position(bytes.end));
        while position < end {
            let wanted = end.saturating_sub(position);
            let extent = partition.extent_at(position, wanted, self.block_bytes, volume, object)?;
            let length = extent.length.min(wanted);
            let (Content::StoredAt(address), 1..) = (extent.content, length) else {
                return Ok(());
            };
            used.used(volume, address, length);
            position = position.saturating_add(length);
        }
        Ok(())
    }

    pub fn a_table_says_where_it_lies(
        &self,
        place: Place,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        match self
            .in_order
            .as_slice()
            .get(usize::from(place.partition))
            .map(|partition| &partition.mapping)
        {
            Some(Mapping::ByAVirtualTable(table)) => Ok(table
                .lies_at(u64::from(place.block), volume, object)?
                .is_some()),
            Some(
                Mapping::InOrder
                | Mapping::WithSparedPackets(_)
                | Mapping::InAMetadataFile(_)
                | Mapping::Unreadable,
            )
            | None => Ok(false),
        }
    }

    pub fn place(
        &self,
        partition: u16,
        stretch: StretchOfBlocks,
        volume: &Volume,
        object: &Object<'_>,
        into: &mut Extents,
    ) -> Result<Placed, InputError> {
        const NO_SUCH_PARTITION: Partition = Partition {
            starts_at: 0,
            mapping: Mapping::Unreadable,
        };
        self.in_order
            .as_slice()
            .get(usize::from(partition))
            .unwrap_or(&NO_SUCH_PARTITION)
            .place(stretch, self.block_bytes, volume, object, into)
    }

    pub fn read_a_block(
        &self,
        place: Place,
        into: &mut [u8],
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<ReadHere, InputError> {
        let Some(partition) = self.in_order.as_slice().get(usize::from(place.partition)) else {
            return Ok(ReadHere::NotAllThere);
        };
        let start = u64::from(place.block).saturating_mul(self.block_bytes);
        let mut done = 0u64;
        let mut left = into;
        while !left.is_empty() {
            let wanted = u64::try_from(left.len()).unwrap_or(u64::MAX);
            let extent = partition.extent_at(
                start.saturating_add(done),
                wanted,
                self.block_bytes,
                volume,
                object,
            )?;
            let length = extent.length.min(wanted);
            let now = usize::try_from(length).unwrap_or(0);
            let (Content::StoredAt(address), 1..) = (extent.content, now) else {
                return Ok(ReadHere::NotAllThere);
            };
            let (fresh, rest) = left.split_at_mut(now);
            if !volume.read_at_the_address(address, fresh, object)? {
                return Ok(ReadHere::NotAllThere);
            }
            done = done.saturating_add(length);
            left = rest;
        }
        Ok(ReadHere::Whole)
    }
}

impl Partition {
    fn place(
        &self,
        stretch: StretchOfBlocks,
        block_bytes: u64,
        volume: &Volume,
        object: &Object<'_>,
        into: &mut Extents,
    ) -> Result<Placed, InputError> {
        let mut placing = Placing {
            volume,
            object,
            into,
            placed: Placed::Whole,
        };
        let mut position = u64::from(stretch.block).saturating_mul(block_bytes);
        let mut left = stretch.length;
        while left > 0 && placing.placed != Placed::NoRoom {
            let next = self.extent_at(position, left, block_bytes, volume, object)?;
            let length = next.length.min(left);
            if length == 0 {
                break;
            }
            placing.add(next.content, length)?;
            position = position.saturating_add(length);
            left = left.saturating_sub(length);
        }
        Ok(placing.placed)
    }

    fn extent_at(
        &self,
        position: u64,
        wanted: u64,
        block_bytes: u64,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<Extent, InputError> {
        let in_order = Extent {
            content: Content::StoredAt(self.starts_at.saturating_add(position)),
            length: wanted,
        };
        let missing = Extent {
            content: Content::Missing,
            length: wanted,
        };
        Ok(match &self.mapping {
            Mapping::InOrder => in_order,
            Mapping::WithSparedPackets(spared) => {
                spared.extent_at(position, block_bytes, self.starts_at)
            }
            Mapping::ByAVirtualTable(virtual_table) => {
                let block = position.checked_div(block_bytes).unwrap_or(0);
                let within = position.checked_rem(block_bytes).unwrap_or(0);
                let content = virtual_table.lies_at(block, volume, object)?.map_or(
                    Content::Missing,
                    |lies_at| {
                        Content::StoredAt(
                            self.starts_at
                                .saturating_add(u64::from(lies_at).saturating_mul(block_bytes))
                                .saturating_add(within),
                        )
                    },
                );
                Extent {
                    content,
                    length: block_bytes.saturating_sub(within),
                }
            }
            Mapping::InAMetadataFile(file) => file.extent_at(position).unwrap_or(missing),
            Mapping::Unreadable => missing,
        })
    }
}

impl SparedPackets {
    pub fn none(memory: &BoundedMemory) -> Self {
        Self {
            packet_blocks: 0,
            in_order: ChargedList::within(memory),
        }
    }

    fn extent_at(&self, position: u64, block_bytes: u64, partition_starts_at: u64) -> Extent {
        let packet_bytes = self.packet_blocks.saturating_mul(block_bytes);
        let starts_at = |packet: &SparedPacket| packet.first_block.saturating_mul(block_bytes);
        let packets = self.in_order.as_slice();
        let next = packets
            .partition_point(|packet| starts_at(packet).saturating_add(packet_bytes) <= position);
        let next = packets.get(next);
        if let Some(packet) = next
            && let Some(within) = position.checked_sub(starts_at(packet))
        {
            return Extent {
                content: Content::StoredAt(packet.lies_at.saturating_add(within)),
                length: packet_bytes.saturating_sub(within),
            };
        }
        Extent {
            content: Content::StoredAt(partition_starts_at.saturating_add(position)),
            length: next.map_or(u64::MAX, |packet| {
                starts_at(packet).saturating_sub(position)
            }),
        }
    }
}

impl VirtualTable {
    fn lies_at(
        &self,
        block: u64,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<Option<u32>, InputError> {
        if block >= self.entries {
            return Ok(None);
        }
        let mut entry = [0u8; 4];
        let at = self
            .first_entry_at
            .saturating_add(block.saturating_mul(VIRTUAL_ENTRY_BYTES));
        let read = self.table.read_at(at, &mut entry, volume, object)?;
        let lies_at = u32::from_le_bytes(entry);
        Ok((read == ReadHere::Whole && lies_at != NOWHERE).then_some(lies_at))
    }
}
