use crate::decoder_history::{DecoderHistory, DecoderMemory};
use crate::held_bytes::ChargedRoom;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar3_filter_records::{FilterPrograms, PROGRAMS_HELD_BYTES, RecordRead};
use crate::rar::rar3_ppmd::{BlockStart, ESCAPE_AT_THE_START, PpmdCoder, PpmdModelHeld, RunEnd};
use crate::rar::rar3_releases::EntryOutput;
use crate::rar::rar3_tables::{ALL_LENGTHS, TableHeader, Tables, table_header};
use crate::rar::rar4_stream::Rar4Stream;
use crate::rar::rar15_decoder::Rar15State;
use crate::rar::rar20_decoder::{Rar20State, Rar20Step};
use debar_matching::{DecodingWork, SetupWork};

const LITERALS: u16 = 256;
const END_OF_BLOCK_SYMBOL: u16 = 256;
const FILTER_SYMBOL: u16 = 257;
const REPEAT_LAST_SYMBOL: u16 = 258;
const FIRST_OLD_DISTANCE_SYMBOL: u16 = 259;
const FIRST_SHORT_MATCH_SYMBOL: u16 = 263;
const FIRST_MATCH_SYMBOL: u16 = 271;
const SHORTEST_MATCH: u32 = 3;
const SHORTEST_REPEAT: u32 = 2;
const SHORT_MATCH_LENGTH: u32 = 2;
pub const LENGTH_BASES: [u32; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
pub const LENGTH_EXTRA_BITS: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
pub const SHORT_DISTANCE_BASES: [u32; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
pub const SHORT_DISTANCE_EXTRA_BITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];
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
const UNFILTERED_RELEASED_WITHIN: u64 = 269;
const PPMD_BYTES_DECODED_TOGETHER: usize = 256;
const PPMD_BACK_TO_LZ: u8 = 0;
const PPMD_END_OF_FILE: u8 = 2;
const PPMD_FILTER: u8 = 3;
const PPMD_MATCH: u8 = 4;
const PPMD_RUN: u8 = 5;
const PPMD_MATCH_DISTANCE_BYTES: usize = 3;
const PPMD_SHORTEST_MATCH: u32 = 32;
const PPMD_NEAREST_MATCH: u32 = 2;
const PPMD_SHORTEST_RUN: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryEnd {
    Ended,
    DataEnded,
    Damaged,
    FirstTablesFailed,
    ModelNotHeld(Limit),
}

const TABLES_AND_MODEL_HELD_BYTES: usize = 128 * 1024;
pub const DECODER_HELD_BYTES: usize = TABLES_AND_MODEL_HELD_BYTES + PROGRAMS_HELD_BYTES;

pub struct Rar3Decoder {
    lz: Rar4Stream,
    rar15: Option<Box<Rar15State>>,
    rar20: Box<Rar20State>,
    tables: Tables,
    lengths: [u8; ALL_LENGTHS],
    tables_in_force: bool,
    ppmd_block: bool,
    previous_low_distance: u32,
    low_distance_repeats: u32,
    distance_slots: [(u32, u32); DISTANCE_SLOTS],
    programs: FilterPrograms,
    escape: u8,
    coder: PpmdCoder,
    _state_charged: ChargedRoom,
}

enum Step {
    Going,
    Ended(EntryEnd),
}

enum TablesRead {
    Read,
    Failed,
    ModelNotHeld(Limit),
}

impl TablesRead {
    const fn step(self) -> Step {
        match self {
            Self::Read => Step::Going,
            Self::Failed => Step::Ended(EntryEnd::Damaged),
            Self::ModelNotHeld(limit) => Step::Ended(EntryEnd::ModelNotHeld(limit)),
        }
    }
}

pub struct Ppmd<'m> {
    pub model: &'m mut PpmdModelHeld,
    pub memory: &'m DecoderMemory,
}

enum RecordBytes {
    Read(Vec<u8>),
    Empty,
    SymbolFailed,
}

impl Rar3Decoder {
    pub fn new(
        window: RarWindow,
        filter_memory: DecoderHistory,
        state_charged: ChargedRoom,
        packed: &Object<'_>,
    ) -> Result<Self, ModuleError> {
        Ok(Self {
            lz: Rar4Stream::new(window, filter_memory),
            rar15: None,
            rar20: Box::new(Rar20State::new()),
            tables: Tables::empty(packed)?,
            lengths: [0; ALL_LENGTHS],
            tables_in_force: false,
            ppmd_block: false,
            previous_low_distance: 0,
            low_distance_repeats: 0,
            distance_slots: distance_slots(),
            programs: FilterPrograms::new(),
            escape: ESCAPE_AT_THE_START,
            coder: PpmdCoder::new(),
            _state_charged: state_charged,
        })
    }

    pub const fn window(&self) -> &RarWindow {
        &self.lz.window
    }

    pub fn grow_the_window(
        &mut self,
        larger: RarWindow,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        self.lz.grow_the_window(larger, packed)
    }

    pub fn entry(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        solid: bool,
        output: &mut EntryOutput<'_>,
        ppmd: &mut Ppmd<'_>,
    ) -> Result<EntryEnd, ModuleError> {
        self.start(solid);
        if !self.tables_in_force {
            match self.table_header_read(bits, packed, ppmd)? {
                TablesRead::Read => {}
                TablesRead::Failed => return Ok(EntryEnd::FirstTablesFailed),
                TablesRead::ModelNotHeld(limit) => return Ok(EntryEnd::ModelNotHeld(limit)),
            }
        }
        let Some(end) = self.decoded(bits, packed, output, ppmd)? else {
            return Ok(EntryEnd::Ended);
        };
        self.lz
            .releases
            .release(&self.lz.window, self.lz.position, packed, output)?;
        Ok(end)
    }

    pub fn entry_ended(&mut self) {
        self.lz.releases.entry_ended();
        self.programs.entry_ended();
    }

    pub const fn bytes_held_back(&self) -> bool {
        self.lz
            .releases
            .unreleased(&self.lz.window, self.lz.position)
            > 0
    }

    pub fn rar15_entry(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        solid: bool,
        output: &mut EntryOutput<'_>,
    ) -> Result<EntryEnd, ModuleError> {
        self.start(solid);
        if solid {
            self.lz.position = self.lz.releases.released_at();
        }
        let mut rar15 = match self.rar15.take() {
            Some(rar15) if solid => rar15,
            Some(_) | None => Box::new(Rar15State::new(packed)?),
        };
        let until = output.decoded_until();
        let work = packed.work();
        let decoded = (|| {
            rar15.entry_started(bits, until, packed)?;
            let mut decoded = 0u64;
            while decoded < until {
                self.lz.position &= self.lz.window.mask();
                if bits.beyond_the_data() {
                    return Ok(EntryEnd::DataEnded);
                }
                self.released_when_due(output)?;
                work.charge_setup_within_the_budget(SetupWork::Rar15Step)?;
                decoded = decoded.saturating_add(rar15.step(&mut self.lz, bits, packed)?);
            }
            Ok::<_, ModuleError>(EntryEnd::Ended)
        })();
        self.rar15 = Some(rar15);
        let end = decoded?;
        self.lz
            .releases
            .released_whole(&self.lz.window, self.lz.position, output)?;
        Ok(end)
    }

    pub fn rar20_entry(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        solid: bool,
        output: &mut EntryOutput<'_>,
    ) -> Result<EntryEnd, ModuleError> {
        self.start(solid);
        if self.rar20.needs_tables(solid)
            && self.rar20.tables_read(bits, packed)? == Rar20Step::TablesFailed
        {
            return Ok(EntryEnd::FirstTablesFailed);
        }
        let until = output.decoded_until();
        let mut decoded = 0u64;
        let end = loop {
            if decoded >= until {
                break EntryEnd::Ended;
            }
            self.lz.position &= self.lz.window.mask();
            if bits.beyond_the_data() {
                break EntryEnd::DataEnded;
            }
            self.released_when_due(output)?;
            if self.rar20.step(&mut self.lz, bits, packed, &mut decoded)? == Rar20Step::TablesFailed
            {
                break EntryEnd::Damaged;
            }
        };
        let end = match self.rar20.last_tables_read(bits, packed)? {
            Rar20Step::TablesFailed => EntryEnd::Damaged,
            Rar20Step::Going => end,
        };
        self.lz
            .releases
            .released_whole(&self.lz.window, self.lz.position, output)?;
        Ok(end)
    }

    fn released_when_due(&mut self, output: &mut EntryOutput<'_>) -> Result<(), ModuleError> {
        if self.lz.releases.due_within(
            &self.lz.window,
            self.lz.position,
            UNFILTERED_RELEASED_WITHIN,
        ) {
            self.lz
                .releases
                .released_whole(&self.lz.window, self.lz.position, output)?;
        }
        Ok(())
    }

    fn start(&mut self, solid: bool) {
        self.lz.started(solid);
        if !solid {
            self.rar20.stream_started();
            self.tables_in_force = false;
            self.lengths = [0; ALL_LENGTHS];
            self.ppmd_block = false;
            self.escape = ESCAPE_AT_THE_START;
            self.programs.forget();
        }
    }

    fn decoded(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        output: &mut EntryOutput<'_>,
        ppmd: &mut Ppmd<'_>,
    ) -> Result<Option<EntryEnd>, ModuleError> {
        loop {
            self.lz.position &= self.lz.window.mask();
            if bits.beyond_the_data() {
                return Ok(Some(EntryEnd::DataEnded));
            }
            if self.lz.releases.due(&self.lz.window, self.lz.position) {
                self.lz
                    .releases
                    .release(&self.lz.window, self.lz.position, packed, output)?;
                if output.past_the_declared_size() {
                    return Ok(None);
                }
            }
            let step = if self.ppmd_block {
                self.ppmd_step(bits, packed, ppmd)?
            } else {
                self.symbol(bits, packed, ppmd)?
            };
            if let Step::Ended(end) = step {
                return Ok(Some(end));
            }
        }
    }

    fn table_header_read(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        ppmd: &mut Ppmd<'_>,
    ) -> Result<TablesRead, ModuleError> {
        let header = table_header(bits, &mut self.lengths, packed)?;
        if !matches!(header, TableHeader::PpmdBlock) {
            self.ppmd_block = false;
            self.previous_low_distance = 0;
            self.low_distance_repeats = 0;
        }
        match header {
            TableHeader::Lz(tables) => {
                self.tables = *tables;
                self.tables_in_force = true;
                Ok(TablesRead::Read)
            }
            TableHeader::PpmdBlock => {
                match ppmd.model.block_started(
                    &mut self.coder,
                    &mut self.escape,
                    bits,
                    packed,
                    ppmd.memory,
                )? {
                    BlockStart::Started => {
                        self.ppmd_block = true;
                        Ok(TablesRead::Read)
                    }
                    BlockStart::Failed => Ok(TablesRead::Failed),
                    BlockStart::NotHeld(limit) => Ok(TablesRead::ModelNotHeld(limit)),
                }
            }
            TableHeader::RepeatAtTheStart => Ok(TablesRead::Failed),
            TableHeader::ReadPastTheData => {
                self.tables_in_force = true;
                Ok(TablesRead::Failed)
            }
        }
    }

    fn ppmd_step(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        ppmd: &mut Ppmd<'_>,
    ) -> Result<Step, ModuleError> {
        let before_due = self
            .lz
            .releases
            .bytes_before_due(&self.lz.window, self.lz.position);
        let mut run = [0u8; PPMD_BYTES_DECODED_TOGETHER];
        let room = usize::try_from(before_due)
            .unwrap_or(PPMD_BYTES_DECODED_TOGETHER)
            .min(PPMD_BYTES_DECODED_TOGETHER);
        let into = run.get_mut(..room).unwrap_or_default();
        let decoded = ppmd
            .model
            .run(&mut self.coder, bits, packed, Some(self.escape), into)?;
        self.lz
            .written(into.get(..decoded.decoded).unwrap_or_default(), bits);
        match decoded.end {
            RunEnd::Paused => return Ok(Step::Going),
            RunEnd::Failed => return self.ppmd_failed(packed, ppmd),
            RunEnd::Escaped => {}
        }
        let Some(code) = ppmd.model.symbol(&mut self.coder, bits, packed)? else {
            return self.ppmd_failed(packed, ppmd);
        };
        match code {
            PPMD_BACK_TO_LZ => Ok(self.table_header_read(bits, packed, ppmd)?.step()),
            PPMD_END_OF_FILE => Ok(Step::Ended(EntryEnd::Ended)),
            PPMD_FILTER => self.ppmd_filter(bits, packed, ppmd),
            PPMD_MATCH => {
                let mut distance = 0u32;
                for _ in 0..PPMD_MATCH_DISTANCE_BYTES {
                    let Some(byte) = ppmd.model.symbol(&mut self.coder, bits, packed)? else {
                        return self.ppmd_failed(packed, ppmd);
                    };
                    distance = distance.wrapping_shl(BYTE_BITS) | u32::from(byte);
                }
                let Some(length) = ppmd.model.symbol(&mut self.coder, bits, packed)? else {
                    return self.ppmd_failed(packed, ppmd);
                };
                self.copied(
                    u32::from(length).wrapping_add(PPMD_SHORTEST_MATCH),
                    distance.wrapping_add(PPMD_NEAREST_MATCH),
                    bits,
                )?;
                Ok(Step::Going)
            }
            PPMD_RUN => {
                let Some(length) = ppmd.model.symbol(&mut self.coder, bits, packed)? else {
                    return self.ppmd_failed(packed, ppmd);
                };
                self.copied(u32::from(length).wrapping_add(PPMD_SHORTEST_RUN), 1, bits)?;
                Ok(Step::Going)
            }
            _ => {
                self.lz.put(self.escape, bits);
                Ok(Step::Going)
            }
        }
    }

    fn ppmd_failed(
        &mut self,
        packed: &Object<'_>,
        ppmd: &mut Ppmd<'_>,
    ) -> Result<Step, ModuleError> {
        ppmd.model.replaced_after_an_error(packed, ppmd.memory)?;
        self.ppmd_block = false;
        Ok(Step::Ended(EntryEnd::Damaged))
    }

    fn ppmd_filter(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        ppmd: &mut Ppmd<'_>,
    ) -> Result<Step, ModuleError> {
        let read = {
            let coder = &mut self.coder;
            let model = &mut *ppmd.model;
            let mut next = || model.symbol(coder, bits, packed);
            match next()? {
                Some(flags) => Some((flags, record_bytes(flags, &mut next, packed)?)),
                None => None,
            }
        };
        match read {
            Some((flags, RecordBytes::Read(record))) => Ok(self.filter_added(flags, &record)),
            Some((_, RecordBytes::Empty)) => Ok(Step::Ended(EntryEnd::Damaged)),
            Some((_, RecordBytes::SymbolFailed)) | None => self.ppmd_failed(packed, ppmd),
        }
    }

    fn symbol(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        ppmd: &mut Ppmd<'_>,
    ) -> Result<Step, ModuleError> {
        let symbol = self.tables.main.read_from(bits)?;
        if symbol < LITERALS {
            self.lz.put(u8::try_from(symbol).unwrap_or(0), bits);
            return Ok(Step::Going);
        }
        let (length, distance) = match symbol {
            END_OF_BLOCK_SYMBOL => return self.end_of_block(bits, packed, ppmd),
            FILTER_SYMBOL => return self.filter(bits, packed),
            REPEAT_LAST_SYMBOL => {
                if self.lz.last_length == 0 {
                    return Ok(Step::Going);
                }
                (
                    self.lz.last_length,
                    self.lz.old_distances.first().copied().unwrap_or(0),
                )
            }
            old if old < FIRST_SHORT_MATCH_SYMBOL => {
                let index = usize::from(old.saturating_sub(FIRST_OLD_DISTANCE_SYMBOL));
                let distance = self.lz.old_distances.get(index).copied().unwrap_or(0);
                if let Some(moved) = self.lz.old_distances.get_mut(..=index) {
                    moved.rotate_right(1);
                }
                let slot = self.tables.length.read_from(bits)?;
                let length = SHORTEST_REPEAT.wrapping_add(slot_value(bits, slot)?);
                self.lz.last_length = length;
                (length, distance)
            }
            short if short < FIRST_MATCH_SYMBOL => {
                let slot = usize::from(short.saturating_sub(FIRST_SHORT_MATCH_SYMBOL));
                let base = SHORT_DISTANCE_BASES.get(slot).copied().unwrap_or(0);
                let extra_bits = SHORT_DISTANCE_EXTRA_BITS.get(slot).copied().unwrap_or(0);
                let distance = 1u32.wrapping_add(base).wrapping_add(bits.bits(extra_bits)?);
                self.newest_distance(distance);
                self.lz.last_length = SHORT_MATCH_LENGTH;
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
                self.lz.last_length = length;
                (length, distance)
            }
        };
        self.copied(length, distance, bits)?;
        Ok(Step::Going)
    }

    fn copied(
        &mut self,
        length: u32,
        distance: u32,
        bits: &mut PackedBits<'_>,
    ) -> Result<(), ModuleError> {
        self.lz.copied(length, distance, bits)
    }

    fn newest_distance(&mut self, distance: u32) {
        self.lz.old_distances.rotate_right(1);
        if let Some(newest) = self.lz.old_distances.first_mut() {
            *newest = distance;
        }
    }

    fn distance(&mut self, bits: &mut PackedBits<'_>) -> Result<u32, ModuleError> {
        let slot = usize::from(self.tables.distance.read_from(bits)?);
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
        let low = self.tables.low_distance.read_from(bits)?;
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
        ppmd: &mut Ppmd<'_>,
    ) -> Result<Step, ModuleError> {
        self.tables_in_force = false;
        if bits.bits(1)? == 1 {
            return Ok(self.table_header_read(bits, packed, ppmd)?.step());
        }
        self.tables_in_force = bits.bits(1)? == 0;
        Ok(Step::Ended(EntryEnd::Ended))
    }

    fn filter(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<Step, ModuleError> {
        let mut next = || -> Result<Option<u8>, ModuleError> {
            Ok(Some(u8::try_from(bits.bits(BYTE_BITS)?).unwrap_or(0)))
        };
        let flags = next()?.unwrap_or(0);
        match record_bytes(flags, &mut next, packed)? {
            RecordBytes::Read(record) => Ok(self.filter_added(flags, &record)),
            RecordBytes::Empty | RecordBytes::SymbolFailed => Ok(Step::Ended(EntryEnd::Damaged)),
        }
    }

    fn filter_added(&mut self, flags: u8, record: &[u8]) -> Step {
        match self
            .programs
            .record(flags, record, self.lz.releases.filters_waiting())
        {
            RecordRead::Read(record) => {
                self.lz
                    .releases
                    .add(&record, &self.lz.window, self.lz.position);
                Step::Going
            }
            RecordRead::EndsTheEntry => Step::Ended(EntryEnd::Damaged),
        }
    }
}

fn record_bytes(
    flags: u8,
    next: &mut impl FnMut() -> Result<Option<u8>, ModuleError>,
    packed: &Object<'_>,
) -> Result<RecordBytes, ModuleError> {
    let length = match u32::from(flags & FILTER_LENGTH_BITS).saturating_add(1) {
        FILTER_LENGTH_IN_A_BYTE => {
            let Some(byte) = next()? else {
                return Ok(RecordBytes::SymbolFailed);
            };
            u32::from(byte).saturating_add(FILTER_LENGTH_IN_A_BYTE)
        }
        FILTER_LENGTH_IN_TWO_BYTES => {
            let Some(high) = next()? else {
                return Ok(RecordBytes::SymbolFailed);
            };
            let Some(low) = next()? else {
                return Ok(RecordBytes::SymbolFailed);
            };
            u32::from(u16::from_be_bytes([high, low]))
        }
        length => length,
    };
    if length == 0 {
        return Ok(RecordBytes::Empty);
    }
    let length = usize::try_from(length).unwrap_or(0);
    packed.charge_decoding(DecodingWork::RarFilterRead {
        bytes: u64::try_from(length).unwrap_or(u64::MAX),
    })?;
    let mut record = Vec::with_capacity(length);
    for _ in 0..length {
        let Some(byte) = next()? else {
            return Ok(RecordBytes::SymbolFailed);
        };
        record.push(byte);
    }
    Ok(RecordBytes::Read(record))
}

fn slot_value(bits: &mut PackedBits<'_>, slot: u16) -> Result<u32, ModuleError> {
    let slot = usize::from(slot);
    let base = LENGTH_BASES.get(slot).copied().unwrap_or(0);
    let extra_bits = LENGTH_EXTRA_BITS.get(slot).copied().unwrap_or(0);
    Ok(base.wrapping_add(bits.bits(extra_bits)?))
}

pub fn distance_slots() -> [(u32, u32); DISTANCE_SLOTS] {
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
