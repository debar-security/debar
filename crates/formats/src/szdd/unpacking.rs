use debar_platform::input::InputError;

use crate::byte_store::Production;
use crate::compressed_bits::CompressedBytes;
use crate::module::ModuleError;
use crate::object::Object;

const HISTORY_BYTES: usize = 4096;
const PLACES_IN_THE_HISTORY: u64 = 0x0fff;
const SHORTEST_COPY: u8 = 3;
const PIECE_BYTES: usize = 16 * 1024;
const BYTES_A_GROUP_CAN_GIVE: usize = 8 * 18;
const TOKENS_IN_A_GROUP: u32 = 8;
const UNITS_FOR_A_GROUP: u64 = 11;
const UNITS_FOR_A_COPY: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub content_starts_at_in_the_history: u64,
    pub history_starts_filled_with: u8,
    pub stops_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unpacked {
    pub length: u64,
    pub data_read: u64,
    pub declared_length_reached: Option<DeclaredLengthReached>,
    pub copied_from_before_its_start: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeclaredLengthReached {
    pub data_read: u64,
    pub inside_a_copy: bool,
}

pub fn unpack(
    data: &Object<'_>,
    declared_length: u64,
    reading: Reading,
    production: &mut dyn Production,
) -> Result<Unpacked, ModuleError> {
    let mut unpacking = Unpacking {
        packed: CompressedBytes::new(data.clone()),
        window: SlidingWindow::filled_with(reading.history_starts_filled_with),
        declared_length,
        content_starts_at: reading.content_starts_at_in_the_history,
        stops_at: reading.stops_at,
        unpacked: Unpacked {
            length: 0,
            data_read: 0,
            declared_length_reached: (declared_length == 0).then_some(DeclaredLengthReached {
                data_read: 0,
                inside_a_copy: false,
            }),
            copied_from_before_its_start: false,
        },
    };
    let mut after_the_group = AfterTheGroup::GoOn;
    while after_the_group == AfterTheGroup::GoOn {
        after_the_group = unpacking.group(data)?;
        if after_the_group == AfterTheGroup::Stop || unpacking.window.holds_a_piece() {
            let piece = unpacking.window.not_handed_out();
            data.charge_decoded(piece.len())?;
            production.write(piece)?;
            unpacking.window.slide();
        }
    }
    unpacking.unpacked.data_read = unpacking.packed.taken();
    Ok(unpacking.unpacked)
}

struct Unpacking<'o> {
    packed: CompressedBytes<'o>,
    window: SlidingWindow,
    declared_length: u64,
    content_starts_at: u64,
    stops_at: u64,
    unpacked: Unpacked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterTheGroup {
    GoOn,
    Stop,
}

impl Unpacking<'_> {
    fn group(&mut self, data: &Object<'_>) -> Result<AfterTheGroup, InputError> {
        if self.unpacked.length >= self.stops_at {
            return Ok(AfterTheGroup::Stop);
        }
        let Some(literals) = self.packed.next_byte()? else {
            return Ok(AfterTheGroup::Stop);
        };
        data.work()
            .charge_within_the_budget(UNITS_FOR_A_GROUP.saturating_add(
                UNITS_FOR_A_COPY.saturating_mul(u64::from(literals.count_zeros())),
            ))?;
        for token in 0..TOKENS_IN_A_GROUP {
            if self.unpacked.length >= self.stops_at {
                return Ok(AfterTheGroup::Stop);
            }
            let Some(first) = self.packed.next_byte()? else {
                return Ok(AfterTheGroup::Stop);
            };
            if literals >> token & 1 == 1 {
                self.window.push(first);
                self.count(1);
                continue;
            }
            let Some(second) = self.packed.next_byte()? else {
                return Ok(AfterTheGroup::Stop);
            };
            self.copy(first, second);
        }
        Ok(AfterTheGroup::GoOn)
    }

    fn copy(&mut self, first: u8, second: u8) {
        let copied_from = u64::from(first) | u64::from(second & 0xf0) << 4;
        let length = u64::from((second & 0x0f).saturating_add(SHORTEST_COPY));
        let back = self
            .content_starts_at
            .wrapping_add(self.unpacked.length)
            .wrapping_sub(copied_from)
            .wrapping_sub(1)
            & PLACES_IN_THE_HISTORY;
        let back = back.saturating_add(1);
        self.unpacked.copied_from_before_its_start |= back > self.unpacked.length;
        let room = self.stops_at.saturating_sub(self.unpacked.length);
        self.window.copy(back, length.min(room));
        self.count(length);
    }

    fn count(&mut self, length: u64) {
        let before = self.unpacked.length;
        let after = before.saturating_add(length);
        if before < self.declared_length && after >= self.declared_length {
            self.unpacked.declared_length_reached = Some(DeclaredLengthReached {
                data_read: self.packed.taken(),
                inside_a_copy: after > self.declared_length,
            });
        }
        self.unpacked.length = after.min(self.stops_at);
    }
}

struct SlidingWindow {
    bytes: Vec<u8>,
}

impl SlidingWindow {
    fn filled_with(fill: u8) -> Self {
        let mut bytes = Vec::with_capacity(
            HISTORY_BYTES
                .saturating_add(PIECE_BYTES)
                .saturating_add(BYTES_A_GROUP_CAN_GIVE),
        );
        bytes.resize(HISTORY_BYTES, fill);
        Self { bytes }
    }

    fn push(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn copy(&mut self, back: u64, length: u64) {
        let back = usize::try_from(back).unwrap_or(HISTORY_BYTES);
        let length = usize::try_from(length).unwrap_or(0);
        let from = self.bytes.len().saturating_sub(back);
        if length <= back {
            self.bytes
                .extend_from_within(from..from.saturating_add(length));
            return;
        }
        let written = self.bytes.len();
        self.bytes.resize(written.saturating_add(length), 0);
        let (earlier, copied) = self.bytes.split_at_mut(written);
        let repeated = earlier.get(from..).unwrap_or_default();
        for (to, byte) in copied.iter_mut().zip(repeated.iter().cycle()) {
            *to = *byte;
        }
    }

    fn holds_a_piece(&self) -> bool {
        self.not_handed_out().len() >= PIECE_BYTES
    }

    fn not_handed_out(&self) -> &[u8] {
        self.bytes.get(HISTORY_BYTES..).unwrap_or_default()
    }

    fn slide(&mut self) {
        let handed_out = self.not_handed_out().len();
        self.bytes.copy_within(handed_out.., 0);
        self.bytes.truncate(HISTORY_BYTES);
    }
}
