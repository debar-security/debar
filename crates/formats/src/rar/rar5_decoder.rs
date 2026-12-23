use debar_matching::SetupWork;

use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::headers::Rar5Distances;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar5_blocks::{BlockHeader, Tables, TablesRead, block_header, tables};
use crate::rar::rar5_filters::FilterKind;
use crate::rar::rar5_output::{EntryOutput, FilteredBlock, Releases, StreamPoint};

const LITERALS: u16 = 256;
const BYTES_A_FILTER_COSTS: usize = 20;
const FILTER_SYMBOL: u16 = 256;
const REPEAT_LAST_SYMBOL: u16 = 257;
const FIRST_OLD_DISTANCE_SYMBOL: u16 = 258;
const FIRST_LENGTH_SYMBOL: u16 = 262;
const OLD_DISTANCES: usize = 4;
const SHORTEST_MATCH: u32 = 2;
const DIRECT_LENGTH_SLOTS: u32 = 8;
const DIRECT_DISTANCE_SLOTS: u32 = 4;
const LOW_DISTANCE_BITS: u32 = 4;
const LONGER_FROM_DISTANCES: [u64; 3] = [0x100, 0x2000, 0x4_0000];
const BASE_DISTANCE_MASK: u64 = 0xffff_ffff;
const FILTER_NUMBER_BYTES_BITS: u32 = 2;
const FILTER_KIND_BITS: u32 = 3;
const DELTA_CHANNELS_BITS: u32 = 5;
const BYTE_BITS: u32 = 8;
const DELTA: u32 = 0;
const X86_CALLS: u32 = 1;
const X86_CALLS_AND_JUMPS: u32 = 2;
const ARM_CALLS: u32 = 3;
pub const LARGEST_FILTER_BLOCK: u32 = 0x40_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryEnd {
    Whole,
    FilteredBytesLost,
    ReadOtherwiseThanDeclared,
    DataEnded,
    Damaged,
}

pub struct Rar5Decoder {
    window: RarWindow,
    position: u64,
    decoded_in_the_stream: u64,
    releases: Releases,
    read_otherwise_than_declared: bool,
    tables: Option<Box<Tables>>,
    distances: Rar5Distances,
    old_distances: [u64; OLD_DISTANCES],
    last_length: u32,
}

enum Step {
    Going,
    InputEnded,
}

impl Rar5Decoder {
    pub const fn new(window: RarWindow) -> Self {
        Self {
            window,
            position: 0,
            decoded_in_the_stream: 0,
            releases: Releases::new(),
            read_otherwise_than_declared: false,
            tables: None,
            distances: Rar5Distances::Base,
            old_distances: [0; OLD_DISTANCES],
            last_length: 0,
        }
    }

    pub fn window(&self) -> &RarWindow {
        &self.window
    }

    pub fn grow_the_window(
        &mut self,
        larger: RarWindow,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        packed.charge_decoded(usize::try_from(larger.size()).unwrap_or(usize::MAX))?;
        packed.charge_decoded_byte_by_byte(
            usize::try_from(self.window.size()).unwrap_or(usize::MAX),
        )?;
        self.releases
            .window_grown(&self.window, &larger, self.reached());
        self.window = self.window.grown_into(larger, self.position);
        Ok(())
    }

    pub fn entry(
        &mut self,
        packed: &Object<'_>,
        solid: bool,
        distances: Rar5Distances,
        output: &mut EntryOutput<'_>,
    ) -> Result<EntryEnd, ModuleError> {
        self.distances = distances;
        let end = self.decoded_entry(packed, solid, output)?;
        Ok(self.ended(end, output))
    }

    fn decoded_entry(
        &mut self,
        packed: &Object<'_>,
        solid: bool,
        output: &mut EntryOutput<'_>,
    ) -> Result<EntryEnd, ModuleError> {
        self.start(solid);
        let mut tables_in_force = self.tables.take();
        let end = self.decoded_with(&mut tables_in_force, packed, output);
        self.tables = tables_in_force;
        end
    }

    fn decoded_with(
        &mut self,
        tables_in_force: &mut Option<Box<Tables>>,
        packed: &Object<'_>,
        output: &mut EntryOutput<'_>,
    ) -> Result<EntryEnd, ModuleError> {
        let mut bits = PackedBits::new(packed.clone());
        let Some(mut header) = self.block(&mut bits, tables_in_force, packed)? else {
            return Ok(EntryEnd::Damaged);
        };
        let Some(mut in_force) = tables_in_force.as_deref() else {
            return Ok(EntryEnd::Damaged);
        };
        let end = loop {
            self.position &= self.window.mask();
            if bits.consumed() >= header.end {
                if bits.consumed() > header.end.max(header.content_from) {
                    self.read_otherwise_than_declared = true;
                }
                if header.last {
                    if bits.data_left_unread() || bits.read_past_the_data() {
                        self.read_otherwise_than_declared = true;
                    }
                    break EntryEnd::Whole;
                }
                let Some(next) = self.block(&mut bits, tables_in_force, packed)? else {
                    return Ok(EntryEnd::Damaged);
                };
                let Some(read) = tables_in_force.as_deref() else {
                    return Ok(EntryEnd::Damaged);
                };
                header = next;
                in_force = read;
                continue;
            }
            if bits.beyond_the_data() {
                break EntryEnd::DataEnded;
            }
            if self.releases.due(&self.window, self.reached()) {
                self.releases
                    .release(&self.window, self.reached(), output)?;
                if output.past_the_declared_size() {
                    if bits.data_left_unread() || bits.read_past_the_data() {
                        self.read_otherwise_than_declared = true;
                    }
                    return Ok(EntryEnd::Whole);
                }
            }
            if let Step::InputEnded = self.symbol(&mut bits, in_force, packed, output)? {
                break EntryEnd::DataEnded;
            }
        };
        self.releases
            .release(&self.window, self.reached(), output)?;
        Ok(end)
    }

    const fn reached(&self) -> StreamPoint {
        StreamPoint {
            decoded: self.decoded_in_the_stream,
            position: self.position,
        }
    }

    fn ended(&mut self, end: EntryEnd, output: &EntryOutput<'_>) -> EntryEnd {
        let passed_over_or_replaced = self.releases.decoded_bytes_lost_since_last_asked();
        let held_back = self.releases.unreleased(self.reached()) > 0
            || self.releases.left_out_block_passed_over(self.reached());
        let filtered_bytes_lost =
            output.filtered_bytes_lost() || passed_over_or_replaced || held_back;
        let read_otherwise_than_declared = std::mem::take(&mut self.read_otherwise_than_declared);
        match end {
            EntryEnd::Whole if filtered_bytes_lost => EntryEnd::FilteredBytesLost,
            EntryEnd::Whole if read_otherwise_than_declared => EntryEnd::ReadOtherwiseThanDeclared,
            end => end,
        }
    }

    fn start(&mut self, solid: bool) {
        self.read_otherwise_than_declared = false;
        if !solid {
            self.old_distances = [0; OLD_DISTANCES];
            self.last_length = 0;
            self.tables = None;
            self.position = 0;
            self.decoded_in_the_stream = 0;
            self.releases.start_a_stream(&self.window);
        }
        self.releases.start_an_entry();
    }

    fn block(
        &self,
        bits: &mut PackedBits<'_>,
        tables_in_force: &mut Option<Box<Tables>>,
        packed: &Object<'_>,
    ) -> Result<Option<BlockHeader>, ModuleError> {
        packed
            .work()
            .charge_setup_within_the_budget(SetupWork::RarBlock)?;
        let Some(header) = block_header(bits)? else {
            return Ok(None);
        };
        if !header.tables_present {
            return Ok(Some(header));
        }
        match tables(bits, self.distances, packed)? {
            TablesRead::Read(read) => {
                *tables_in_force = Some(read);
                Ok(Some(header))
            }
            TablesRead::ReadPastTheData => {
                if tables_in_force.is_none() {
                    *tables_in_force = Some(Box::new(Tables::zeroed(self.distances, packed)?));
                }
                Ok(None)
            }
            TablesRead::Refused => Ok(None),
        }
    }

    fn symbol(
        &mut self,
        bits: &mut PackedBits<'_>,
        tables: &Tables,
        packed: &Object<'_>,
        output: &mut EntryOutput<'_>,
    ) -> Result<Step, ModuleError> {
        let symbol = tables.main.read_from(bits, packed)?;
        if symbol < LITERALS {
            self.put(u8::try_from(symbol).unwrap_or(0));
            return Ok(Step::Going);
        }
        let (length, distance) = match symbol {
            FILTER_SYMBOL => return self.filter(bits, packed, output),
            REPEAT_LAST_SYMBOL => {
                if self.last_length == 0 {
                    return Ok(Step::Going);
                }
                let distance = self.old_distances.first().copied().unwrap_or(0);
                (self.last_length, distance)
            }
            old if old < FIRST_LENGTH_SYMBOL => {
                let index = usize::from(old.saturating_sub(FIRST_OLD_DISTANCE_SYMBOL));
                let distance = self.old_distances.get(index).copied().unwrap_or(0);
                if let Some(moved) = self.old_distances.get_mut(..=index) {
                    moved.rotate_right(1);
                }
                let slot = tables.length.read_from(bits, packed)?;
                let length = length_of(bits, slot)?;
                self.last_length = length;
                (length, distance)
            }
            slot => {
                let mut length = length_of(bits, slot.saturating_sub(FIRST_LENGTH_SYMBOL))?;
                let distance = distance_of(bits, tables, self.distances, packed)?;
                for longer_from in LONGER_FROM_DISTANCES {
                    if distance > longer_from {
                        length = length.saturating_add(1);
                    }
                }
                self.old_distances.rotate_right(1);
                if let Some(newest) = self.old_distances.first_mut() {
                    *newest = distance;
                }
                self.last_length = length;
                (length, distance)
            }
        };
        packed.charge_decoded_byte_by_byte(usize::try_from(length).unwrap_or(usize::MAX))?;
        let mask = self.window.mask();
        for _ in 0..length {
            let from = self.position.wrapping_sub(distance) & mask;
            let byte = self.window.byte(from);
            self.put(byte);
        }
        Ok(Step::Going)
    }

    fn put(&mut self, byte: u8) {
        let mask = self.window.mask();
        self.window.set(self.position & mask, byte);
        self.position = self.position.wrapping_add(1) & mask;
        self.decoded_in_the_stream = self.decoded_in_the_stream.saturating_add(1);
    }

    fn filter(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        output: &mut EntryOutput<'_>,
    ) -> Result<Step, ModuleError> {
        packed.charge_decoded_byte_by_byte(BYTES_A_FILTER_COSTS)?;
        if bits.beyond_the_data() {
            return Ok(Step::InputEnded);
        }
        let start = filter_number(bits)?;
        let mut length = filter_number(bits)?;
        if length > LARGEST_FILTER_BLOCK {
            self.read_otherwise_than_declared = true;
            length = 0;
        }
        let kind = match bits.bits(FILTER_KIND_BITS)? {
            DELTA => FilteredBlock::Transformed(FilterKind::Delta {
                channels: usize::try_from(bits.bits(DELTA_CHANNELS_BITS)?)
                    .unwrap_or(0)
                    .saturating_add(1),
            }),
            X86_CALLS => FilteredBlock::Transformed(FilterKind::X86Calls),
            X86_CALLS_AND_JUMPS => FilteredBlock::Transformed(FilterKind::X86CallsAndJumps),
            ARM_CALLS => FilteredBlock::Transformed(FilterKind::ArmCalls),
            _ => FilteredBlock::LeftOut,
        };
        let reached = self.reached();
        self.releases
            .add_filter(&self.window, reached, (start, length), kind, output)?;
        Ok(Step::Going)
    }
}

fn length_of(bits: &mut PackedBits<'_>, slot: u16) -> Result<u32, ModuleError> {
    let slot = u32::from(slot);
    if slot < DIRECT_LENGTH_SLOTS {
        return Ok(SHORTEST_MATCH.wrapping_add(slot));
    }
    let extra_bits = (slot / 4).saturating_sub(1);
    let base = (4 | (slot & 3)).checked_shl(extra_bits).unwrap_or(0);
    let extra = bits.bits(extra_bits)?;
    Ok(SHORTEST_MATCH.wrapping_add(base).wrapping_add(extra))
}

fn distance_of(
    bits: &mut PackedBits<'_>,
    tables: &Tables,
    distances: Rar5Distances,
    packed: &Object<'_>,
) -> Result<u64, ModuleError> {
    let slot = u32::from(tables.distance.read_from(bits, packed)?);
    if slot < DIRECT_DISTANCE_SLOTS {
        return Ok(u64::from(slot).wrapping_add(1));
    }
    let extra_bits = (slot / 2).saturating_sub(1);
    let base = u64::from(2 | (slot & 1))
        .checked_shl(extra_bits)
        .unwrap_or(0);
    let extra = if extra_bits >= LOW_DISTANCE_BITS {
        let high = bits
            .wide_bits(extra_bits.saturating_sub(LOW_DISTANCE_BITS))?
            .checked_shl(LOW_DISTANCE_BITS)
            .unwrap_or(0);
        high.wrapping_add(u64::from(tables.low_distance.read_from(bits, packed)?))
    } else {
        u64::from(bits.bits(extra_bits)?)
    };
    let distance = base.wrapping_add(extra).wrapping_add(1);
    Ok(match distances {
        Rar5Distances::Base => distance & BASE_DISTANCE_MASK,
        Rar5Distances::Extended => distance,
    })
}

fn filter_number(bits: &mut PackedBits<'_>) -> Result<u32, ModuleError> {
    let bytes = bits.bits(FILTER_NUMBER_BYTES_BITS)?.saturating_add(1);
    let mut value = 0u32;
    for index in 0..bytes {
        value = value.wrapping_add(
            bits.bits(BYTE_BITS)?
                .checked_shl(index.saturating_mul(BYTE_BITS))
                .unwrap_or(0),
        );
    }
    Ok(value)
}
