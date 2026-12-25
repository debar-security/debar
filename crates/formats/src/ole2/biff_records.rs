use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::Fields;

pub const LONGEST_RECORD: u16 = 8228;
const BYTES_READ_PAST_THE_LONGEST_RECORD: usize = 4;
const RECORD_HEADER_BYTES: u64 = 4;
const READ_AHEAD_BYTES: usize = 64 * 1024;
const DRAWING_GROUP: u16 = 0x00eb;
const BEGINNING: u16 = 0x0809;
const END: u16 = 0x000a;
const SHEET: u16 = 0x0085;
const CONTINUED: u16 = 0x003c;
const LARGEST_DRAWING_GROUP: u64 = 1 << 30;

pub struct BiffRecords<S> {
    stream: S,
    read_ahead: Vec<u8>,
    read_ahead_at: u64,
    at: u64,
    record: RecordBuffer,
    previous_opcode: Option<u16>,
    drawing_group_length: Option<u64>,
    record_is_drawing_group: bool,
    sheets: Sheets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextRecord {
    Record { opcode: u16, length: u16 },
    End,
    Damaged(RecordDamage),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordDamage {
    LongerThanAnyRecord,
    CutShort,
    DrawingGroupNotHeld,
}

#[derive(Debug, Default)]
struct Sheets {
    open: u64,
    furthest_begins_at: u32,
    have_ended: bool,
}

impl Sheets {
    fn note(&mut self, opcode: u16, data: &[u8], ended_at: u64) {
        match opcode {
            BEGINNING => self.open = self.open.saturating_add(1),
            SHEET if !self.have_ended => {
                if let Some(begins_at) = data.first_chunk::<4>() {
                    self.furthest_begins_at =
                        self.furthest_begins_at.max(u32::from_le_bytes(*begins_at));
                }
            }
            END if self.open > 0 => {
                self.open = self.open.saturating_sub(1);
                self.have_ended |= self.open == 0 && u64::from(self.furthest_begins_at) < ended_at;
            }
            _ => {}
        }
    }
}

pub struct RecordBuffer {
    bytes: Box<[u8]>,
    length: usize,
}

impl RecordBuffer {
    fn new() -> Self {
        Self {
            bytes: vec![
                0u8;
                usize::from(LONGEST_RECORD)
                    .saturating_add(BYTES_READ_PAST_THE_LONGEST_RECORD)
            ]
            .into_boxed_slice(),
            length: 0,
        }
    }

    pub fn data(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or_default()
    }

    pub fn reused(&self) -> &[u8] {
        &self.bytes
    }
}

impl<S: ObjectBytes> BiffRecords<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read_ahead: Vec::new(),
            read_ahead_at: 0,
            at: 0,
            record: RecordBuffer::new(),
            previous_opcode: None,
            drawing_group_length: None,
            record_is_drawing_group: false,
            sheets: Sheets::default(),
        }
    }

    pub const fn record(&self) -> &RecordBuffer {
        &self.record
    }

    pub const fn record_is_drawing_group(&self) -> bool {
        self.record_is_drawing_group
    }

    pub const fn sheets_have_ended(&self) -> bool {
        self.sheets.have_ended
    }

    fn note_drawing_group(&mut self, opcode: u16, length: u16) -> bool {
        self.record_is_drawing_group = opcode == DRAWING_GROUP
            || (opcode == CONTINUED && self.previous_opcode == Some(DRAWING_GROUP));
        if opcode != CONTINUED {
            self.previous_opcode = Some(opcode);
        }
        if !self.record_is_drawing_group {
            return true;
        }
        let length = u64::from(length);
        let Some(held) = self.drawing_group_length else {
            self.drawing_group_length = (opcode == DRAWING_GROUP).then_some(length);
            return true;
        };
        let grown = held.saturating_add(length);
        self.drawing_group_length = Some(grown);
        grown != 0 && grown <= LARGEST_DRAWING_GROUP
    }

    pub fn next(&mut self) -> Result<NextRecord, InputError> {
        let left = self.stream.length().saturating_sub(self.at);
        if left < RECORD_HEADER_BYTES {
            return Ok(NextRecord::End);
        }
        let mut header = [0u8; 4];
        self.take(&mut header)?;
        let fields = Fields::of(&header);
        let opcode = fields.u16_at(0);
        let length = fields.u16_at(2);
        if length > LONGEST_RECORD {
            return Ok(NextRecord::Damaged(RecordDamage::LongerThanAnyRecord));
        }
        if self.stream.length().saturating_sub(self.at) < u64::from(length) {
            return Ok(NextRecord::Damaged(RecordDamage::CutShort));
        }
        let mut data = std::mem::take(&mut self.record.bytes);
        let taken = data
            .get_mut(..usize::from(length))
            .map_or(Ok(()), |into| self.take(into));
        self.record.bytes = data;
        taken?;
        self.record.length = usize::from(length);
        if !self.note_drawing_group(opcode, length) {
            return Ok(NextRecord::Damaged(RecordDamage::DrawingGroupNotHeld));
        }
        self.sheets.note(opcode, self.record.data(), self.at);
        Ok(NextRecord::Record { opcode, length })
    }

    fn take(&mut self, into: &mut [u8]) -> Result<(), InputError> {
        let mut filled = 0usize;
        while filled < into.len() {
            let held_from = self.at.saturating_sub(self.read_ahead_at);
            let held = usize::try_from(held_from)
                .ok()
                .and_then(|from| self.read_ahead.get(from..))
                .filter(|held| !held.is_empty());
            let Some(held) = held else {
                self.read_more()?;
                continue;
            };
            let Some(into_rest) = into.get_mut(filled..) else {
                break;
            };
            let count = held.len().min(into_rest.len());
            if let (Some(to), Some(from)) = (into_rest.get_mut(..count), held.get(..count)) {
                to.copy_from_slice(from);
            }
            filled = filled.saturating_add(count);
            self.at = self
                .at
                .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    fn read_more(&mut self) -> Result<(), InputError> {
        let left = self.stream.length().saturating_sub(self.at);
        let wanted = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .clamp(1, READ_AHEAD_BYTES);
        self.read_ahead.resize(wanted, 0);
        self.read_ahead_at = self.at;
        self.stream.read_at(self.at, &mut self.read_ahead)
    }
}
