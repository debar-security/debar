use debar_matching::SetupWork;

use crate::held_bytes::ChargedRoom;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::headers::Rar5Distances;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar5_blocks::{BlockHeader, Tables, TablesRead, block_header, tables};
use crate::rar::rar5_filter_records::{FilterRecord, filter_record};
use crate::rar::rar5_matches::{Match, Recency, RecentMatches, distance_of, length_of};
use crate::rar::rar5_output::EntryOutput;
use crate::rar::rar5_releases::Releases;

pub const DECODER_HELD_BYTES: u64 = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryEnd {
    Whole,
    FilteredBytesLost,
    ReadOtherwiseThanDeclared,
    DataEnded,
    Damaged,
}

enum MainSymbol {
    Byte(u8),
    Filter,
    LatestMatch,
    RecentDistance(Recency),
    NewMatch { length_symbol: u16 },
}

impl MainSymbol {
    fn of(symbol: u16) -> Self {
        match symbol {
            0..=255 => {
                let [byte, _] = symbol.to_le_bytes();
                Self::Byte(byte)
            }
            256 => Self::Filter,
            257 => Self::LatestMatch,
            258 => Self::RecentDistance(Recency::Latest),
            259 => Self::RecentDistance(Recency::OneBefore),
            260 => Self::RecentDistance(Recency::TwoBefore),
            261 => Self::RecentDistance(Recency::ThreeBefore),
            262.. => Self::NewMatch {
                length_symbol: symbol.saturating_sub(262),
            },
        }
    }
}

enum BlockEnd {
    AllDecoded,
    PastTheDeclaredSize,
    DataEnded,
}

pub struct Rar5Decoder {
    tables_in_force: Option<Box<Tables>>,
    stream: DecodedStream,
    _state_charged: ChargedRoom,
}

struct DecodedStream {
    window: RarWindow,
    reached: u64,
    releases: Releases,
    recent_matches: RecentMatches,
    read_otherwise_than_declared: bool,
}

struct EntryBeingDecoded<'e, 'o, 's> {
    packed: &'e Object<'o>,
    bits: PackedBits<'o>,
    distances: Rar5Distances,
    output: &'e mut EntryOutput<'s>,
}

impl Rar5Decoder {
    pub fn new(window: RarWindow, state_charged: ChargedRoom) -> Self {
        Self {
            tables_in_force: None,
            stream: DecodedStream {
                window,
                reached: 0,
                releases: Releases::new(),
                recent_matches: RecentMatches::default(),
                read_otherwise_than_declared: false,
            },
            _state_charged: state_charged,
        }
    }

    pub fn window(&self) -> &RarWindow {
        &self.stream.window
    }

    pub fn grow_the_window(
        &mut self,
        larger: RarWindow,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        self.stream.grow_the_window(larger, packed)
    }

    pub fn entry(
        &mut self,
        packed: &Object<'_>,
        solid: bool,
        distances: Rar5Distances,
        output: &mut EntryOutput<'_>,
    ) -> Result<EntryEnd, ModuleError> {
        if !solid {
            self.tables_in_force = None;
            self.stream.start_afresh();
        }
        let mut entry = EntryBeingDecoded {
            packed,
            bits: PackedBits::new(packed.clone()),
            distances,
            output,
        };
        self.stream.read_otherwise_than_declared = false;
        let end = self.blocks_of(&mut entry)?;
        Ok(self.stream.ended(end, output))
    }

    fn blocks_of(
        &mut self,
        entry: &mut EntryBeingDecoded<'_, '_, '_>,
    ) -> Result<EntryEnd, ModuleError> {
        loop {
            let Some(block) = self.block_opened(entry)? else {
                return Ok(EntryEnd::Damaged);
            };
            let Some(tables) = self.tables_in_force.as_deref() else {
                return Ok(EntryEnd::Damaged);
            };
            match self.stream.block(&block, tables, entry)? {
                BlockEnd::AllDecoded if !block.last => {}
                BlockEnd::AllDecoded => {
                    self.stream.compare_with_the_packed_size(&entry.bits);
                    self.stream.release(entry.output)?;
                    return Ok(EntryEnd::Whole);
                }
                BlockEnd::PastTheDeclaredSize => {
                    self.stream.compare_with_the_packed_size(&entry.bits);
                    return Ok(EntryEnd::Whole);
                }
                BlockEnd::DataEnded => {
                    self.stream.release(entry.output)?;
                    return Ok(EntryEnd::DataEnded);
                }
            }
        }
    }

    fn block_opened(
        &mut self,
        entry: &mut EntryBeingDecoded<'_, '_, '_>,
    ) -> Result<Option<BlockHeader>, ModuleError> {
        let packed = entry.packed;
        packed
            .work()
            .charge_setup_within_the_budget(SetupWork::RarBlock)?;
        let Some(header) = block_header(&mut entry.bits)? else {
            return Ok(None);
        };
        if !header.tables_present {
            return Ok(Some(header));
        }
        match tables(&mut entry.bits, entry.distances, packed)? {
            TablesRead::Read(read) => {
                self.tables_in_force = Some(read);
                Ok(Some(header))
            }
            TablesRead::ReadPastTheData => {
                if self.tables_in_force.is_none() {
                    let zeroed = Tables::zeroed(entry.distances, packed)?;
                    self.tables_in_force = Some(Box::new(zeroed));
                }
                Ok(None)
            }
            TablesRead::Refused => Ok(None),
        }
    }
}

impl DecodedStream {
    fn grow_the_window(
        &mut self,
        larger: RarWindow,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        self.reached = self
            .releases
            .window_grown(&self.window, &larger, self.reached);
        self.window = self.window.grown_into(larger, self.reached, packed)?;
        Ok(())
    }

    fn start_afresh(&mut self) {
        self.reached = 0;
        self.recent_matches = RecentMatches::default();
        self.releases.start_a_stream(&self.window);
    }

    fn ended(&mut self, end: EntryEnd, output: &EntryOutput<'_>) -> EntryEnd {
        let passed_over_or_replaced = self.releases.decoded_bytes_lost_since_last_asked();
        let held_back = self.releases.unreleased(self.reached) > 0
            || self.releases.left_out_block_passed_over(self.reached);
        self.releases.entry_ended();
        let filtered_bytes_lost =
            output.filtered_bytes_lost() || passed_over_or_replaced || held_back;
        let read_otherwise_than_declared = std::mem::take(&mut self.read_otherwise_than_declared);
        match end {
            EntryEnd::Whole if filtered_bytes_lost => EntryEnd::FilteredBytesLost,
            EntryEnd::Whole if read_otherwise_than_declared => EntryEnd::ReadOtherwiseThanDeclared,
            end => end,
        }
    }

    fn block(
        &mut self,
        block: &BlockHeader,
        tables: &Tables,
        entry: &mut EntryBeingDecoded<'_, '_, '_>,
    ) -> Result<BlockEnd, ModuleError> {
        while entry.bits.consumed() < block.end {
            if entry.bits.beyond_the_data() {
                return Ok(BlockEnd::DataEnded);
            }
            if self.releases.due(&self.window, self.reached) {
                self.release(entry.output)?;
                if entry.output.past_the_declared_size() {
                    return Ok(BlockEnd::PastTheDeclaredSize);
                }
            }
            match MainSymbol::of(tables.main.read_from(&mut entry.bits)?) {
                MainSymbol::Byte(byte) => self.put(byte, &mut entry.bits),
                MainSymbol::Filter => {
                    let Some(record) = filter_record(&mut entry.bits, entry.packed)? else {
                        return Ok(BlockEnd::DataEnded);
                    };
                    self.take_filter(record, entry.output)?;
                }
                MainSymbol::LatestMatch => {
                    if let Some(latest) = self.recent_matches.latest() {
                        self.copy(latest, &mut entry.bits)?;
                    }
                }
                MainSymbol::RecentDistance(recency) => {
                    let length_symbol = tables.length.read_from(&mut entry.bits)?;
                    let length = length_of(length_symbol, &mut entry.bits)?;
                    let again = self.recent_matches.matched_again_at(recency, length);
                    self.copy(again, &mut entry.bits)?;
                }
                MainSymbol::NewMatch { length_symbol } => {
                    let length = length_of(length_symbol, &mut entry.bits)?;
                    let distance = distance_of(tables, entry.distances, &mut entry.bits)?;
                    let new = self.recent_matches.matched_at(distance, length);
                    self.copy(new, &mut entry.bits)?;
                }
            }
        }
        if entry.bits.consumed() > block.end.max(block.content_from) {
            self.read_otherwise_than_declared = true;
        }
        Ok(BlockEnd::AllDecoded)
    }

    fn compare_with_the_packed_size(&mut self, bits: &PackedBits<'_>) {
        if bits.data_left_unread() || bits.read_past_the_data() {
            self.read_otherwise_than_declared = true;
        }
    }

    fn release(&mut self, output: &mut EntryOutput<'_>) -> Result<(), ModuleError> {
        self.releases.release(&self.window, self.reached, output)
    }

    fn put(&mut self, byte: u8, bits: &mut PackedBits<'_>) {
        self.window.set(self.reached, byte, bits.tally());
        self.reached = self.reached.saturating_add(1);
    }

    fn copy(&mut self, copied: Match, bits: &mut PackedBits<'_>) -> Result<(), ModuleError> {
        let Match { distance, length } = copied;
        self.window
            .copy_from_behind(self.reached, distance, length, bits.tally())?;
        self.reached = self.reached.saturating_add(length);
        Ok(())
    }

    fn take_filter(
        &mut self,
        record: FilterRecord,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        if record.is_too_long_to_apply() {
            self.read_otherwise_than_declared = true;
        }
        self.releases
            .take_filter(&self.window, self.reached, record, output)
    }
}
