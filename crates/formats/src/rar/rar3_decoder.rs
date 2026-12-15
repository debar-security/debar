use crate::decoder_history::DecoderHistory;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::{PEEKED_BITS, PackedBits};
use crate::rar::rar_codes::RarCode;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar3_filter_records::{FilterPrograms, RecordRead};
use crate::rar::rar3_releases::{EntryOutput, Releases};
use crate::rar::rar3_tables::{ALL_LENGTHS, TableHeader, Tables, table_header};

const LITERALS: u16 = 256;
const END_OF_BLOCK_SYMBOL: u16 = 256;
const FILTER_SYMBOL: u16 = 257;
const REPEAT_LAST_SYMBOL: u16 = 258;
const FIRST_OLD_DISTANCE_SYMBOL: u16 = 259;
const FIRST_SHORT_MATCH_SYMBOL: u16 = 263;
const FIRST_MATCH_SYMBOL: u16 = 271;
const OLD_DISTANCES: usize = 4;
const SHORTEST_MATCH: u32 = 3;
const SHORTEST_REPEAT: u32 = 2;
const SHORT_MATCH_LENGTH: u32 = 2;
const LENGTH_BASES: [u32; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LENGTH_EXTRA_BITS: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const SHORT_DISTANCE_BASES: [u32; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SHORT_DISTANCE_EXTRA_BITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];
const DISTANCE_SLOTS_OF_EACH_WIDTH: [u32; 19] =
    [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12];
const DISTANCE_SLOTS: usize = 60;
const LAST_PLAIN_DISTANCE_SLOT: usize = 9;
const LOW_DISTANCE_BITS: u32 = 4;
const LOW_DISTANCE_REPEATED: u16 = 16;
const LOW_DISTANCE_REPEATS: u32 = 15;
const LONGER_FROM_DISTANCES: [u32; 2] = [0x2000, 0x4_0000];
const FILTER_LENGTH_BITS: u8 = 0x07;
const FILTER_LENGTH_IN_A_BYTE: u32 = 7;
const FILTER_LENGTH_IN_TWO_BYTES: u32 = 8;
const BYTE_BITS: u32 = 8;
const TWO_BYTES_BITS: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryEnd {
    Ended,
    DataEnded,
    Damaged,
    FirstTablesFailed,
    PpmdBlockReached,
}

pub struct Rar3Decoder {
    window: RarWindow,
    position: u64,
    tables: Tables,
    lengths: [u8; ALL_LENGTHS],
    tables_in_force: bool,
    ppmd_block: bool,
    old_distances: [u32; OLD_DISTANCES],
    last_length: u32,
    previous_low_distance: u32,
    low_distance_repeats: u32,
    distance_slots: [(u32, u32); DISTANCE_SLOTS],
    programs: FilterPrograms,
    releases: Releases,
}

enum Step {
    Going,
    Ended(EntryEnd),
}

impl Rar3Decoder {
    pub fn new(
        window: RarWindow,
        filter_memory: DecoderHistory,
        packed: &Object<'_>,
    ) -> Result<Self, ModuleError> {
        Ok(Self {
            window,
            position: 0,
            tables: Tables::empty(packed)?,
            lengths: [0; ALL_LENGTHS],
            tables_in_force: false,
            ppmd_block: false,
            old_distances: [0; OLD_DISTANCES],
            last_length: 0,
            previous_low_distance: 0,
            low_distance_repeats: 0,
            distance_slots: distance_slots(),
            programs: FilterPrograms::new(),
            releases: Releases::new(filter_memory),
        })
    }

    pub const fn window(&self) -> &RarWindow {
        &self.window
    }

    pub fn grow_the_window(
        &mut self,
        larger: RarWindow,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        packed.charge_decoded(usize::try_from(larger.size()).unwrap_or(usize::MAX))?;
        self.window = self.window.grown_into(larger, self.position);
        Ok(())
    }

    pub fn entry(
        &mut self,
        packed: &Object<'_>,
        solid: bool,
        output: &mut EntryOutput<'_>,
    ) -> Result<EntryEnd, ModuleError> {
        self.start(solid);
        let mut bits = PackedBits::new(packed.clone());
        if !self.tables_in_force && !self.table_header_read(&mut bits, packed)? {
            return Ok(EntryEnd::FirstTablesFailed);
        }
        let Some(end) = self.decoded(&mut bits, packed, output)? else {
            return Ok(EntryEnd::Ended);
        };
        self.releases
            .release(&self.window, self.position, packed, output)?;
        Ok(end)
    }

    pub const fn bytes_held_back(&self) -> bool {
        self.releases.unreleased(&self.window, self.position) > 0
    }

    fn start(&mut self, solid: bool) {
        if !solid {
            self.position = 0;
            self.releases.start_a_stream();
            self.tables_in_force = false;
            self.lengths = [0; ALL_LENGTHS];
            self.ppmd_block = false;
            self.old_distances = [0; OLD_DISTANCES];
            self.last_length = 0;
            self.programs.forget();
        }
        self.releases.start_an_entry();
    }

    fn decoded(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        output: &mut EntryOutput<'_>,
    ) -> Result<Option<EntryEnd>, ModuleError> {
        loop {
            self.position &= self.window.mask();
            if bits.beyond_the_data() {
                return Ok(Some(EntryEnd::DataEnded));
            }
            if self.releases.due(&self.window, self.position) {
                self.releases
                    .release(&self.window, self.position, packed, output)?;
                if output.past_the_declared_size() {
                    return Ok(None);
                }
            }
            if self.ppmd_block {
                return Ok(Some(EntryEnd::PpmdBlockReached));
            }
            if let Step::Ended(end) = self.symbol(bits, packed)? {
                return Ok(Some(end));
            }
        }
    }

    fn table_header_read(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        match table_header(bits, &self.lengths, packed)? {
            TableHeader::Lz { tables, lengths } => {
                self.tables = *tables;
                self.lengths = *lengths;
                self.tables_in_force = true;
                self.ppmd_block = false;
                self.previous_low_distance = 0;
                self.low_distance_repeats = 0;
                Ok(true)
            }
            TableHeader::PpmdBlock => {
                self.ppmd_block = true;
                Ok(true)
            }
            TableHeader::RepeatAtTheStart => Ok(false),
            TableHeader::ReadPastTheData => {
                self.tables_in_force = true;
                Ok(false)
            }
        }
    }

    fn symbol(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<Step, ModuleError> {
        let symbol = decoded(bits, &self.tables.main)?;
        if symbol < LITERALS {
            packed.charge_decoded(1)?;
            self.put(u8::try_from(symbol).unwrap_or(0));
            return Ok(Step::Going);
        }
        let (length, distance) = match symbol {
            END_OF_BLOCK_SYMBOL => return self.end_of_block(bits, packed),
            FILTER_SYMBOL => return self.filter(bits, packed),
            REPEAT_LAST_SYMBOL => {
                if self.last_length == 0 {
                    return Ok(Step::Going);
                }
                (
                    self.last_length,
                    self.old_distances.first().copied().unwrap_or(0),
                )
            }
            old if old < FIRST_SHORT_MATCH_SYMBOL => {
                let index = usize::from(old.saturating_sub(FIRST_OLD_DISTANCE_SYMBOL));
                let distance = self.old_distances.get(index).copied().unwrap_or(0);
                if let Some(moved) = self.old_distances.get_mut(..=index) {
                    moved.rotate_right(1);
                }
                let slot = decoded(bits, &self.tables.length)?;
                let length = SHORTEST_REPEAT.wrapping_add(slot_value(bits, slot)?);
                self.last_length = length;
                (length, distance)
            }
            short if short < FIRST_MATCH_SYMBOL => {
                let slot = usize::from(short.saturating_sub(FIRST_SHORT_MATCH_SYMBOL));
                let base = SHORT_DISTANCE_BASES.get(slot).copied().unwrap_or(0);
                let extra_bits = SHORT_DISTANCE_EXTRA_BITS.get(slot).copied().unwrap_or(0);
                let distance = 1u32.wrapping_add(base).wrapping_add(bits.bits(extra_bits)?);
                self.newest_distance(distance);
                self.last_length = SHORT_MATCH_LENGTH;
                (SHORT_MATCH_LENGTH, distance)
            }
            slot => {
                let mut length = SHORTEST_MATCH
                    .wrapping_add(slot_value(bits, slot.saturating_sub(FIRST_MATCH_SYMBOL))?);
                let distance = self.distance(bits)?;
                for longer_from in LONGER_FROM_DISTANCES {
                    if distance >= longer_from {
                        length = length.saturating_add(1);
                    }
                }
                self.newest_distance(distance);
                self.last_length = length;
                (length, distance)
            }
        };
        packed.charge_decoded(usize::try_from(length).unwrap_or(usize::MAX))?;
        let mask = self.window.mask();
        for _ in 0..length {
            let from = self.position.wrapping_sub(u64::from(distance)) & mask;
            let byte = self.window.byte(from);
            self.put(byte);
        }
        Ok(Step::Going)
    }

    fn newest_distance(&mut self, distance: u32) {
        self.old_distances.rotate_right(1);
        if let Some(newest) = self.old_distances.first_mut() {
            *newest = distance;
        }
    }

    fn distance(&mut self, bits: &mut PackedBits<'_>) -> Result<u32, ModuleError> {
        let slot = usize::from(decoded(bits, &self.tables.distance)?);
        let (base, extra_bits) = self.distance_slots.get(slot).copied().unwrap_or((0, 0));
        let extra = if slot <= LAST_PLAIN_DISTANCE_SLOT {
            bits.bits(extra_bits)?
        } else {
            let high = bits
                .bits(extra_bits.saturating_sub(LOW_DISTANCE_BITS))?
                .checked_shl(LOW_DISTANCE_BITS)
                .unwrap_or(0);
            high.wrapping_add(self.low_distance(bits)?)
        };
        Ok(1u32.wrapping_add(base).wrapping_add(extra))
    }

    fn low_distance(&mut self, bits: &mut PackedBits<'_>) -> Result<u32, ModuleError> {
        if self.low_distance_repeats > 0 {
            self.low_distance_repeats = self.low_distance_repeats.saturating_sub(1);
            return Ok(self.previous_low_distance);
        }
        let low = decoded(bits, &self.tables.low_distance)?;
        if low == LOW_DISTANCE_REPEATED {
            self.low_distance_repeats = LOW_DISTANCE_REPEATS;
            return Ok(self.previous_low_distance);
        }
        self.previous_low_distance = u32::from(low);
        Ok(self.previous_low_distance)
    }

    fn end_of_block(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<Step, ModuleError> {
        self.tables_in_force = false;
        if bits.bits(1)? == 1 {
            return Ok(if self.table_header_read(bits, packed)? {
                Step::Going
            } else {
                Step::Ended(EntryEnd::Damaged)
            });
        }
        self.tables_in_force = bits.bits(1)? == 0;
        Ok(Step::Ended(EntryEnd::Ended))
    }

    fn filter(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<Step, ModuleError> {
        let flags = u8::try_from(bits.bits(BYTE_BITS)?).unwrap_or(0);
        let length = match u32::from(flags & FILTER_LENGTH_BITS).saturating_add(1) {
            FILTER_LENGTH_IN_A_BYTE => bits
                .bits(BYTE_BITS)?
                .saturating_add(FILTER_LENGTH_IN_A_BYTE),
            FILTER_LENGTH_IN_TWO_BYTES => bits.bits(TWO_BYTES_BITS)?,
            length => length,
        };
        if length == 0 {
            return Ok(Step::Ended(EntryEnd::Damaged));
        }
        let length = usize::try_from(length).unwrap_or(0);
        packed.charge_decoded(length)?;
        let mut record = Vec::with_capacity(length);
        for _ in 0..length {
            record.push(u8::try_from(bits.bits(BYTE_BITS)?).unwrap_or(0));
        }
        match self
            .programs
            .record(flags, &record, self.releases.filters_waiting())
        {
            RecordRead::Read(record) => {
                self.releases.add(&record, &self.window, self.position);
                Ok(Step::Going)
            }
            RecordRead::EndsTheEntry => Ok(Step::Ended(EntryEnd::Damaged)),
        }
    }

    fn put(&mut self, byte: u8) {
        let mask = self.window.mask();
        self.window.set(self.position & mask, byte);
        self.position = self.position.wrapping_add(1) & mask;
    }
}

fn decoded(bits: &mut PackedBits<'_>, code: &RarCode) -> Result<u16, ModuleError> {
    let decoded = code.decoded(bits.peek(PEEKED_BITS)?);
    bits.skip(decoded.bits);
    Ok(decoded.symbol)
}

fn slot_value(bits: &mut PackedBits<'_>, slot: u16) -> Result<u32, ModuleError> {
    let slot = usize::from(slot);
    let base = LENGTH_BASES.get(slot).copied().unwrap_or(0);
    let extra_bits = LENGTH_EXTRA_BITS.get(slot).copied().unwrap_or(0);
    Ok(base.wrapping_add(bits.bits(extra_bits)?))
}

fn distance_slots() -> [(u32, u32); DISTANCE_SLOTS] {
    let mut slots = [(0u32, 0u32); DISTANCE_SLOTS];
    let mut base = 0u32;
    let mut slot = 0usize;
    for (width, count) in (0u32..).zip(DISTANCE_SLOTS_OF_EACH_WIDTH) {
        for _ in 0..count {
            if let Some(entry) = slots.get_mut(slot) {
                *entry = (base, width);
            }
            base = base.wrapping_add(1u32.checked_shl(width).unwrap_or(0));
            slot = slot.saturating_add(1);
        }
    }
    slots
}
