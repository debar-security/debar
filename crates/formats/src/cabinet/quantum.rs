use debar_matching::SetupWork;
use debar_platform::input::InputError;

use crate::cabinet::data_blocks::DataBlocks;
use crate::cabinet::decoder_input::InputHalt;
use crate::cabinet::folder_bytes::{FRAME_BYTES, Wanted};
use crate::cabinet::quantum_input::{QuantumInput, ReadBits};
use crate::cabinet::quantum_model::{QuantumModel, Shrinking};
use crate::cabinet::quantum_window::QuantumWindow;
use crate::decoder_history::DecoderHistory;
use crate::object::Object;

const LITERAL_MODELS: usize = 4;
const LITERALS_OF_A_MODEL: u8 = 64;
const MATCH_OF_THREE: u8 = 4;
const MATCH_OF_FOUR: u8 = 5;
const SELECTORS: usize = 7;
const POSITION_SLOTS_OF_THREE: usize = 24;
const POSITION_SLOTS_OF_FOUR: usize = 36;
const LENGTH_SLOTS: usize = 27;
const LAST_LENGTH_SLOT: u8 = 26;
const LAST_LENGTH_BASE: usize = 254;
const SHORTEST_LONG_MATCH: usize = 5;
const POSITION_SLOTS_FOR_EACH_WIDTH: u8 = 2;
const LENGTH_SLOTS_FOR_EACH_WIDTH: u8 = 4;
const SLOTS_BEFORE_THE_WIDTHS: u8 = 2;
const LENGTH_OF_THREE: usize = 3;
const LENGTH_OF_FOUR: usize = 4;
const TOP_BIT: u32 = 0x8000;
const BELOW_THE_TOP_BIT: u32 = 0x7fff;
const REGISTER_MASK: u32 = 0xffff;
const REGISTER_BITS: u32 = 16;

pub type Taking<'t> = &'t mut dyn FnMut(&[u8]) -> Result<Wanted, InputError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantumFailure {
    pub in_the_step_from: u64,
    pub handed_out_up_to: u64,
}

enum Halt {
    Input(InputError),
    InputFailed,
    PastTheFrame { handed_out_up_to: u64 },
}

impl From<InputHalt> for Halt {
    fn from(halt: InputHalt) -> Self {
        match halt {
            InputHalt::Input(error) => Self::Input(error),
            InputHalt::Failed => Self::InputFailed,
        }
    }
}

impl From<InputError> for Halt {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

type Step<T> = Result<T, Halt>;

struct Interval {
    low: u32,
    high: u32,
    code: ReadBits,
}

struct Models {
    selector: QuantumModel,
    literals: [QuantumModel; LITERAL_MODELS],
    positions_of_three: QuantumModel,
    positions_of_four: QuantumModel,
    positions: QuantumModel,
    lengths: QuantumModel,
}

pub struct QuantumDecoder<'o> {
    input: QuantumInput<'o>,
    interval: Option<Interval>,
    models: Models,
    window: QuantumWindow,
    history: DecoderHistory,
    decoded: u64,
    step_from: u64,
    handed_on: u64,
    left_in_the_frame: usize,
    failure: Option<QuantumFailure>,
    unsure_from: Option<u64>,
}

impl<'o> QuantumDecoder<'o> {
    pub fn new(
        cabinet: Object<'o>,
        blocks: DataBlocks,
        window: QuantumWindow,
        whole_window: DecoderHistory,
    ) -> Self {
        Self {
            input: QuantumInput::new(cabinet, blocks),
            interval: None,
            models: Models::for_a_window(window),
            window,
            history: whole_window,
            decoded: 0,
            step_from: 0,
            handed_on: 0,
            left_in_the_frame: FRAME_BYTES,
            failure: None,
            unsure_from: None,
        }
    }

    pub const fn history_mut(&mut self) -> &mut DecoderHistory {
        &mut self.history
    }

    pub const fn read_up_to(&self) -> u64 {
        self.input.read_up_to()
    }

    pub fn packed_bytes_read(&self) -> u64 {
        self.input.bytes_of_the_file_taken()
    }

    pub const fn decoded(&self) -> u64 {
        self.decoded
    }

    pub const fn step_from(&self) -> u64 {
        self.step_from
    }

    pub const fn failure(&self) -> Option<QuantumFailure> {
        self.failure
    }

    pub const fn unsure_from(&self) -> Option<u64> {
        self.unsure_from
    }

    pub fn decode_up_to(&mut self, position: u64, take: Taking<'_>) -> Result<(), InputError> {
        while self.decoded < position && self.failure.is_none() {
            self.step_from = self.decoded;
            match self.step(take) {
                Ok(Wanted::More) => {}
                Ok(Wanted::Enough) => return Ok(()),
                Err(Halt::Input(error)) => return Err(error),
                Err(Halt::InputFailed) => {
                    let last_byte = self.decoded.saturating_sub(1).max(self.step_from);
                    self.failure = Some(QuantumFailure {
                        in_the_step_from: self.step_from,
                        handed_out_up_to: self.window.start_holding(last_byte),
                    });
                }
                Err(Halt::PastTheFrame { handed_out_up_to }) => {
                    self.failure = Some(QuantumFailure {
                        in_the_step_from: self.step_from,
                        handed_out_up_to,
                    });
                }
            }
        }
        self.hand_on(take).map(|_| ())
    }

    fn step(&mut self, take: Taking<'_>) -> Step<Wanted> {
        let selector = self.symbol(|models| &mut models.selector)?;
        let wanted = match selector {
            MATCH_OF_THREE => {
                let slot = self.symbol(|models| &mut models.positions_of_three)?;
                let offset = self.offset(slot)?;
                self.copy_match(offset, LENGTH_OF_THREE, take)?
            }
            MATCH_OF_FOUR => {
                let slot = self.symbol(|models| &mut models.positions_of_four)?;
                let offset = self.offset(slot)?;
                self.copy_match(offset, LENGTH_OF_FOUR, take)?
            }
            0 => self.literal(|[first, _, _, _]| first, take)?,
            1 => self.literal(|[_, second, _, _]| second, take)?,
            2 => self.literal(|[_, _, third, _]| third, take)?,
            3 => self.literal(|[_, _, _, fourth]| fourth, take)?,
            _ => {
                let slot = self.symbol(|models| &mut models.lengths)?;
                let length = self.length(slot)?;
                let slot = self.symbol(|models| &mut models.positions)?;
                let offset = self.offset(slot)?;
                self.copy_match(offset, length, take)?
            }
        };
        if self.left_in_the_frame == 0 {
            self.input.start_after_the_next_block_end_mark()?;
            self.interval = None;
            self.left_in_the_frame = FRAME_BYTES;
        }
        Ok(wanted)
    }

    fn literal(
        &mut self,
        chosen: impl FnOnce(&mut [QuantumModel; LITERAL_MODELS]) -> &mut QuantumModel,
        take: Taking<'_>,
    ) -> Step<Wanted> {
        let literal = self.symbol(|models| chosen(&mut models.literals))?;
        self.put(literal, take)
    }

    fn symbol(&mut self, chosen: impl FnOnce(&mut Models) -> &mut QuantumModel) -> Step<u8> {
        let work = self.input.cabinet().work();
        work.charge_setup_within_the_budget(SetupWork::QuantumSymbol)?;
        let mut interval = match self.interval.take() {
            Some(interval) => interval,
            None => self.started_frame()?,
        };
        let model = chosen(&mut self.models);
        let total = model.total();
        let range = interval.high.wrapping_sub(interval.low).wrapping_add(1);
        let frequency = interval
            .code
            .value
            .wrapping_sub(interval.low)
            .wrapping_add(1)
            .wrapping_mul(total)
            .wrapping_sub(1)
            .checked_div(range)
            .unwrap_or(0);
        let share = model.grown_by_the_symbol_at(frequency);
        let shrinking = model.shrinking_due();
        if shrinking != Shrinking::NotDue {
            self.input.cabinet().work().charge_setup_within_the_budget(
                SetupWork::QuantumModelShrunk {
                    symbols: model.symbols(),
                    sorted: shrinking == Shrinking::Sorting,
                },
            )?;
            if shrinking == Shrinking::Sorting {
                model.sort();
            } else {
                model.halve();
            }
        }
        let part_up_to = |frequency: u32| {
            frequency
                .wrapping_mul(range)
                .checked_div(total)
                .unwrap_or(0)
        };
        interval.high = interval
            .low
            .wrapping_add(part_up_to(share.up_to))
            .wrapping_sub(1);
        interval.low = interval.low.wrapping_add(part_up_to(share.below));
        if interval.code.missing != 0 && !interval.holds_whatever_was_missing() {
            self.is_unsure_from(self.decoded);
        }
        interval.widen(&mut self.input)?;
        self.interval = Some(interval);
        Ok(share.symbol)
    }

    fn started_frame(&mut self) -> Step<Interval> {
        let frame = self.input.first_word_of_a_frame()?;
        let whole_frame = u64::try_from(FRAME_BYTES).unwrap_or(u64::MAX);
        if frame.declared_length != whole_frame {
            self.is_unsure_from(
                self.decoded
                    .saturating_add(frame.declared_length.min(whole_frame)),
            );
        }
        Ok(Interval {
            low: 0,
            high: REGISTER_MASK,
            code: frame.word,
        })
    }

    fn is_unsure_from(&mut self, position: u64) {
        self.unsure_from = Some(
            self.unsure_from
                .map_or(position, |before| before.min(position)),
        );
    }

    fn offset(&mut self, slot: u8) -> Step<usize> {
        let (base, extra) = slot_values(slot, POSITION_SLOTS_FOR_EACH_WIDTH);
        Ok(base.saturating_add(self.number(extra)?).saturating_add(1))
    }

    fn length(&mut self, slot: u8) -> Step<usize> {
        let (base, extra) = if slot >= LAST_LENGTH_SLOT {
            (LAST_LENGTH_BASE, 0)
        } else {
            slot_values(slot, LENGTH_SLOTS_FOR_EACH_WIDTH)
        };
        Ok(base
            .saturating_add(self.number(extra)?)
            .saturating_add(SHORTEST_LONG_MATCH))
    }

    fn number(&mut self, bits: u32) -> Step<usize> {
        let number = self.input.number(bits)?;
        if number.missing != 0 {
            self.is_unsure_from(self.decoded);
        }
        Ok(usize::try_from(number.value).unwrap_or(0))
    }

    fn put(&mut self, byte: u8, take: Taking<'_>) -> Step<Wanted> {
        if let Some(slot) = self.history.byte_mut(self.window.place_of(self.decoded)) {
            *slot = byte;
        }
        self.left_in_the_frame = self.left_in_the_frame.saturating_sub(1);
        Ok(self.advanced_by(1, take)?)
    }

    fn copy_match(&mut self, offset: usize, length: usize, take: Taking<'_>) -> Step<Wanted> {
        self.input.cabinet().charge_decoded(length)?;
        if u64::try_from(offset).unwrap_or(u64::MAX) > self.decoded {
            self.is_unsure_from(self.decoded);
        }
        let to_the_window_end = self
            .window
            .bytes()
            .saturating_sub(self.window.place_of(self.decoded));
        if length > self.left_in_the_frame {
            if length > to_the_window_end {
                self.copy(offset, to_the_window_end, take)?;
            }
            return Err(Halt::PastTheFrame {
                handed_out_up_to: self.window.start_holding(self.decoded),
            });
        }
        self.left_in_the_frame = self.left_in_the_frame.saturating_sub(length);
        Ok(self.copy(offset, length, take)?)
    }

    fn copy(
        &mut self,
        offset: usize,
        length: usize,
        take: Taking<'_>,
    ) -> Result<Wanted, InputError> {
        let window = self.window.bytes();
        let mut left = length;
        while left > 0 {
            let to = self.window.place_of(self.decoded);
            let from = if offset <= to {
                to.saturating_sub(offset)
            } else {
                to.saturating_add(window).saturating_sub(offset)
            };
            let run = left
                .min(window.saturating_sub(to))
                .min(window.saturating_sub(from));
            if run == 0 {
                break;
            }
            copy_within_the_window(&mut self.history, from, to, run);
            left = left.saturating_sub(run);
            if self.advanced_by(run, take)? == Wanted::Enough {
                return Ok(Wanted::Enough);
            }
        }
        Ok(Wanted::More)
    }

    fn advanced_by(&mut self, count: usize, take: Taking<'_>) -> Result<Wanted, InputError> {
        self.decoded = self
            .decoded
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        if self.window.place_of(self.decoded) == 0 {
            return self.hand_on(take);
        }
        Ok(Wanted::More)
    }

    fn hand_on(&mut self, take: Taking<'_>) -> Result<Wanted, InputError> {
        let count = self.decoded.saturating_sub(self.handed_on);
        if count == 0 {
            return Ok(Wanted::More);
        }
        let from = self.window.place_of(self.handed_on);
        let to = from.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
        self.handed_on = self.decoded;
        self.history
            .bytes(from..to)
            .map_or(Ok(Wanted::Enough), take)
    }
}

impl Interval {
    const fn holds_whatever_was_missing(&self) -> bool {
        let least = self.code.value & !self.code.missing;
        let most = self.code.value | self.code.missing;
        self.low <= least && most <= self.high
    }

    fn widen(&mut self, input: &mut QuantumInput<'_>) -> Result<(), InputHalt> {
        let settled = ones_from_bit(!(self.low ^ self.high), REGISTER_BITS);
        self.shift(settled, input)?;
        let straddling = ones_from_bit(self.low & !self.high, REGISTER_BITS - 1);
        if straddling > 0 {
            let top = ReadBits {
                value: self.code.value & TOP_BIT,
                missing: self.code.missing & TOP_BIT,
            };
            self.shift(straddling, input)?;
            self.low &= BELOW_THE_TOP_BIT;
            self.high |= TOP_BIT;
            self.code.value = (self.code.value & BELOW_THE_TOP_BIT) | top.value;
            self.code.missing = (self.code.missing & BELOW_THE_TOP_BIT) | top.missing;
        }
        Ok(())
    }

    fn shift(&mut self, count: u32, input: &mut QuantumInput<'_>) -> Result<(), InputHalt> {
        if count == 0 {
            return Ok(());
        }
        let next = input.shifted_in(count)?;
        let vacated = shifted(1, count).wrapping_sub(1);
        self.low = shifted(self.low, count) & REGISTER_MASK;
        self.high = (shifted(self.high, count) | vacated) & REGISTER_MASK;
        self.code.value = (shifted(self.code.value, count) | next.value) & REGISTER_MASK;
        self.code.missing = (shifted(self.code.missing, count) | next.missing) & REGISTER_MASK;
        Ok(())
    }
}

impl Models {
    fn for_a_window(window: QuantumWindow) -> Self {
        let slots = window.position_slots();
        Self {
            selector: QuantumModel::of(0, SELECTORS),
            literals: [0, 1, 2, 3].map(|quarter: u8| {
                QuantumModel::of(
                    quarter.saturating_mul(LITERALS_OF_A_MODEL),
                    usize::from(LITERALS_OF_A_MODEL),
                )
            }),
            positions_of_three: QuantumModel::of(0, slots.min(POSITION_SLOTS_OF_THREE)),
            positions_of_four: QuantumModel::of(0, slots.min(POSITION_SLOTS_OF_FOUR)),
            positions: QuantumModel::of(0, slots),
            lengths: QuantumModel::of(0, LENGTH_SLOTS),
        }
    }
}

pub const QUANTUM_STARTING_WORK: usize = 96 * 1024;

fn slot_values(slot: u8, slots_for_each_width: u8) -> (usize, u32) {
    let Some(beyond_the_first) = slot.checked_sub(SLOTS_BEFORE_THE_WIDTHS) else {
        return (usize::from(slot), 0);
    };
    let extra = beyond_the_first
        .checked_div(slots_for_each_width)
        .map_or(0, u32::from);
    let place_in_the_width = beyond_the_first
        .checked_rem(slots_for_each_width)
        .map_or(0, usize::from);
    let before_the_width = (1usize << extra)
        .saturating_sub(1)
        .saturating_mul(usize::from(slots_for_each_width));
    let base = usize::from(SLOTS_BEFORE_THE_WIDTHS)
        .saturating_add(before_the_width)
        .saturating_add(place_in_the_width << extra);
    (base, extra)
}

fn copy_within_the_window(history: &mut DecoderHistory, from: usize, to: usize, length: usize) {
    if from < to {
        let distance = to.saturating_sub(from);
        let Some(reached) = history.bytes_mut(from..to.saturating_add(length)) else {
            return;
        };
        let mut filled = distance;
        while filled < reached.len() {
            let run = filled.min(reached.len().saturating_sub(filled));
            reached.copy_within(..run, filled);
            filled = filled.saturating_add(run);
        }
        return;
    }
    let Some((written, never_written)) =
        history.written_and_never_written(from..from.saturating_add(length))
    else {
        return;
    };
    let copied = written.len();
    let zeroed = to.saturating_add(copied);
    if copied > 0
        && let Some(reached) = history.bytes_mut(to..from.saturating_add(copied))
    {
        reached.copy_within(from.saturating_sub(to).., 0);
    }
    if let Some(zeros) = history.bytes_mut(zeroed..zeroed.saturating_add(never_written)) {
        zeros.fill(0);
    }
}

fn ones_from_bit(register: u32, below: u32) -> u32 {
    shifted(register, u32::BITS.saturating_sub(below)).leading_ones()
}

fn shifted(value: u32, count: u32) -> u32 {
    value.checked_shl(count).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{
        LENGTH_SLOTS_FOR_EACH_WIDTH, POSITION_SLOTS_FOR_EACH_WIDTH, ones_from_bit, slot_values,
    };

    #[test]
    fn a_slot_stands_for_the_values_after_those_of_the_slots_before_it() {
        for (slots, width) in [
            (42u8, POSITION_SLOTS_FOR_EACH_WIDTH),
            (26, LENGTH_SLOTS_FOR_EACH_WIDTH),
        ] {
            let mut next = 0usize;
            for slot in 0..slots {
                let (base, extra) = slot_values(slot, width);
                assert_eq!(base, next, "slot {slot}");
                next = next.saturating_add(1 << extra);
            }
        }
        assert_eq!(
            slot_values(41, POSITION_SLOTS_FOR_EACH_WIDTH),
            (1_572_864, 19)
        );
        assert_eq!(slot_values(25, LENGTH_SLOTS_FOR_EACH_WIDTH), (222, 5));
    }

    #[test]
    fn ones_are_counted_from_the_named_bit_down() {
        assert_eq!(ones_from_bit(0xe000, 16), 3);
        assert_eq!(ones_from_bit(0x6000, 15), 2);
        assert_eq!(ones_from_bit(0x9000, 15), 0);
    }
}
