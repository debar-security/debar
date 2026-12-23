use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

use crate::byte_store::Production;
use crate::compressed_bits::CompressedBytes;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;

const HEADER_BYTES: usize = 16;
const HEADER_LENGTH: u64 = 16;
const LENGTH_FIELD_BYTES: u64 = 4;
const PACKED: [u8; 4] = *b"LZFu";
const STORED: [u8; 4] = *b"MELA";
const HISTORY_BYTES: usize = 4096;
const PLACES_IN_THE_HISTORY: usize = 0x0fff;
const SHORTEST_COPY: usize = 2;
const PIECE_BYTES: usize = 16 * 1024;
const BYTES_A_GROUP_CAN_GIVE: usize = 8 * 17;
const TOKENS_IN_A_GROUP: u32 = 8;
const UNITS_FOR_THE_HEADER: u64 = 80;
const UNITS_FOR_A_GROUP: u64 = 11;
const UNITS_FOR_A_COPY: u64 = 3;
const SUMMED_BEFORE_THE_TEXT: [u8; 4] = [0xff; 4];
const CHECKSUM_OF_A_STORED_TEXT: u32 = 0;
const EVERY_HISTORY_STARTS_WITH: &[u8; 207] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}\
{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New Roman\
Courier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RichText {
    Packed(PackedText),
    Stored(StoredText),
    PackedInAnUnknownWay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackedText {
    pub value: ObjectWindow,
    stated_length: u32,
    unpacked_length: u32,
    checksum: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredText {
    pub text: ObjectWindow,
    pub is_as_stated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unpacked {
    pub read_from: ObjectWindow,
    pub unread: ObjectWindow,
    pub reached_its_end: bool,
    pub is_as_stated: bool,
}

pub fn rich_text_in(file: &Object<'_>, value: ObjectWindow) -> Result<RichText, InputError> {
    let mut header = [0; HEADER_BYTES];
    if value.length < header.length() {
        return Ok(RichText::PackedInAnUnknownWay);
    }
    file.work().charge_within_the_budget(UNITS_FOR_THE_HEADER)?;
    file.read_at(value.offset, &mut header)?;
    let [
        s0,
        s1,
        s2,
        s3,
        u0,
        u1,
        u2,
        u3,
        p0,
        p1,
        p2,
        p3,
        checksum @ ..,
    ] = header;
    let stated_length = u32::from_le_bytes([s0, s1, s2, s3]);
    let unpacked_length = u32::from_le_bytes([u0, u1, u2, u3]);
    let checksum = u32::from_le_bytes(checksum);
    Ok(match [p0, p1, p2, p3] {
        PACKED => RichText::Packed(PackedText {
            value,
            stated_length,
            unpacked_length,
            checksum,
        }),
        STORED => {
            let text = after(value, HEADER_LENGTH);
            RichText::Stored(StoredText {
                text,
                is_as_stated: checksum == CHECKSUM_OF_A_STORED_TEXT
                    && text.length == u64::from(unpacked_length)
                    && value.length == LENGTH_FIELD_BYTES.saturating_add(u64::from(stated_length)),
            })
        }
        _ => RichText::PackedInAnUnknownWay,
    })
}

const fn after(value: ObjectWindow, length: u64) -> ObjectWindow {
    ObjectWindow {
        offset: value.offset.saturating_add(length),
        length: value.length.saturating_sub(length),
    }
}

pub fn unpack(
    file: &Object<'_>,
    text: PackedText,
    production: &mut dyn Production,
) -> Result<Unpacked, ModuleError> {
    let packed = after(text.value, HEADER_LENGTH);
    let Some(data) = file.window(packed.offset, packed.length) else {
        return Err(ModuleError::Input(InputError::BeyondTheEnd {
            offset: packed.offset,
            wanted: packed.length,
            length: file.length(),
        }));
    };
    let mut unpacking = Unpacking {
        packed: CompressedBytes::new(data),
        text: TextWithItsHistory::at_the_start(),
        copied_what_was_never_written: false,
    };
    let mut written = 0u64;
    let mut after_the_group = AfterTheGroup::GoOn;
    while after_the_group == AfterTheGroup::GoOn {
        after_the_group = unpacking.group(file)?;
        if after_the_group != AfterTheGroup::GoOn || unpacking.text.holds_a_piece() {
            let piece = unpacking.text.not_handed_out();
            file.charge_decoded(piece.len())?;
            production.write(piece)?;
            written = written.saturating_add(u64::try_from(piece.len()).unwrap_or(u64::MAX));
            unpacking.text.slide();
        }
    }
    let read = unpacking.packed.taken();
    let whole = HEADER_LENGTH.saturating_add(read);
    let reached_its_end = after_the_group == AfterTheGroup::TheTextEnds;
    let is_as_stated = reached_its_end
        && !unpacking.copied_what_was_never_written
        && whole == text.value.length
        && whole == LENGTH_FIELD_BYTES.saturating_add(u64::from(text.stated_length))
        && written == u64::from(text.unpacked_length)
        && checksum_of(file, packed.offset, read)? == text.checksum;
    Ok(Unpacked {
        read_from: ObjectWindow {
            offset: text.value.offset,
            length: whole,
        },
        unread: after(text.value, whole),
        reached_its_end,
        is_as_stated,
    })
}

fn checksum_of(file: &Object<'_>, offset: u64, length: u64) -> Result<u32, InputError> {
    let mut sum = Crc::new();
    sum.update(&SUMMED_BEFORE_THE_TEXT);
    let mut piece = Vec::new();
    let mut read = 0u64;
    while read < length {
        let step = length
            .saturating_sub(read)
            .min(u64::try_from(PIECE_BYTES).unwrap_or(u64::MAX));
        piece.resize(usize::try_from(step).unwrap_or(0), 0);
        file.work()
            .charge_bytes_within_the_budget(ByteWork::Digested, step)?;
        file.read_at(offset.saturating_add(read), &mut piece)?;
        sum.update(&piece);
        read = read.saturating_add(step);
    }
    Ok(!sum.sum())
}

struct Unpacking<'o> {
    packed: CompressedBytes<'o>,
    text: TextWithItsHistory,
    copied_what_was_never_written: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterTheGroup {
    GoOn,
    TheTextEnds,
    TheDataRunsOut,
}

impl Unpacking<'_> {
    fn group(&mut self, file: &Object<'_>) -> Result<AfterTheGroup, InputError> {
        let Some(copies) = self.packed.next_byte()? else {
            return Ok(AfterTheGroup::TheDataRunsOut);
        };
        file.work().charge_within_the_budget(
            UNITS_FOR_A_GROUP
                .saturating_add(UNITS_FOR_A_COPY.saturating_mul(u64::from(copies.count_ones()))),
        )?;
        for token in 0..TOKENS_IN_A_GROUP {
            let Some(first) = self.packed.next_byte()? else {
                return Ok(AfterTheGroup::TheDataRunsOut);
            };
            if copies >> token & 1 == 0 {
                self.text.push(first);
                continue;
            }
            let Some(second) = self.packed.next_byte()? else {
                return Ok(AfterTheGroup::TheDataRunsOut);
            };
            let reference = u16::from_be_bytes([first, second]);
            let place = usize::from(reference >> 4);
            let length = usize::from(reference & 0x0f).saturating_add(SHORTEST_COPY);
            match self.text.copy(place, length) {
                Copied::Text => {}
                Copied::WhatWasNeverWritten => self.copied_what_was_never_written = true,
                Copied::NothingAsItIsTheEnd => return Ok(AfterTheGroup::TheTextEnds),
            }
        }
        Ok(AfterTheGroup::GoOn)
    }
}

enum Copied {
    Text,
    WhatWasNeverWritten,
    NothingAsItIsTheEnd,
}

struct TextWithItsHistory {
    bytes: Vec<u8>,
    next_place: usize,
    never_written: usize,
}

impl TextWithItsHistory {
    fn at_the_start() -> Self {
        let mut bytes = Vec::with_capacity(
            HISTORY_BYTES
                .saturating_add(PIECE_BYTES)
                .saturating_add(BYTES_A_GROUP_CAN_GIVE),
        );
        let never_written = HISTORY_BYTES.saturating_sub(EVERY_HISTORY_STARTS_WITH.len());
        bytes.resize(never_written, 0);
        bytes.extend_from_slice(EVERY_HISTORY_STARTS_WITH);
        Self {
            bytes,
            next_place: EVERY_HISTORY_STARTS_WITH.len(),
            never_written,
        }
    }

    fn push(&mut self, byte: u8) {
        self.bytes.push(byte);
        self.moved_on_by(1);
    }

    fn copy(&mut self, place: usize, length: usize) -> Copied {
        let back = self.next_place.wrapping_sub(place) & PLACES_IN_THE_HISTORY;
        if back == 0 {
            return Copied::NothingAsItIsTheEnd;
        }
        let written_before = HISTORY_BYTES.saturating_sub(self.never_written);
        let copied = if back > written_before {
            Copied::WhatWasNeverWritten
        } else {
            Copied::Text
        };
        let from = self.bytes.len().saturating_sub(back);
        if length <= back {
            self.bytes
                .extend_from_within(from..from.saturating_add(length));
        } else {
            let end = self.bytes.len();
            self.bytes.resize(end.saturating_add(length), 0);
            let (earlier, added) = self.bytes.split_at_mut(end);
            let repeated = earlier.get(from..).unwrap_or_default();
            for (to, byte) in added.iter_mut().zip(repeated.iter().cycle()) {
                *to = *byte;
            }
        }
        self.moved_on_by(length);
        copied
    }

    const fn moved_on_by(&mut self, length: usize) {
        self.next_place = self.next_place.wrapping_add(length) & PLACES_IN_THE_HISTORY;
        self.never_written = self.never_written.saturating_sub(length);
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
