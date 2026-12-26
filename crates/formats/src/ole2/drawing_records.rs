use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::Fields;
use crate::object::{Object, ReadingCharged, Regenerable};
use crate::pulled::Reading;

const RECORD_HEADER_BYTES: usize = 4;
const BLOCK_BYTES: usize = 64 * 1024;
const CONTINUED: u16 = 0x003c;
const UNITS_FOR_A_RECORD: u64 = 2;
const UNITS_FOR_A_PIECE: u64 = 16;
const KINDS_THAT_HOLD_DRAWINGS: [KindOfRecord; 4] = [
    KindOfRecord {
        opcode: 0x00eb,
        bytes_before_the_drawing: 0,
    },
    KindOfRecord {
        opcode: 0x00ec,
        bytes_before_the_drawing: 0,
    },
    KindOfRecord {
        opcode: 0x0866,
        bytes_before_the_drawing: 14,
    },
    KindOfRecord {
        opcode: 0x1066,
        bytes_before_the_drawing: 0,
    },
];

#[derive(Debug, Clone, Copy)]
struct KindOfRecord {
    opcode: u16,
    bytes_before_the_drawing: u64,
}

#[derive(Debug, Clone, Copy)]
struct Piece {
    position: u32,
    at: u32,
}

struct Pieces {
    listed: ChargedList<Piece>,
    length: u32,
}

pub struct DrawingRecords<'o> {
    workbook: Object<'o>,
    pieces: Pieces,
}

impl Pieces {
    fn joined_by(&mut self, at: u64, length: u64) -> bool {
        let (Ok(at), Ok(length)) = (u32::try_from(at), u32::try_from(length)) else {
            return false;
        };
        let position = self.length;
        let Some(grown) = position.checked_add(length) else {
            return false;
        };
        if length > 0 && !self.listed.pushed(Piece { position, at }) {
            return false;
        }
        self.length = grown;
        true
    }

    fn piece_from(&self, position: u32) -> Option<(u64, u64)> {
        let pieces = self.listed.as_slice();
        let after = pieces.partition_point(|piece| piece.position <= position);
        let piece = pieces.get(after.checked_sub(1)?)?;
        let ends = pieces.get(after).map_or(self.length, |next| next.position);
        let within = position.checked_sub(piece.position)?;
        Some((
            u64::from(piece.at).checked_add(u64::from(within))?,
            u64::from(ends.checked_sub(position)?),
        ))
    }
}

pub fn drawings_of_a_workbook<'o>(
    workbook: &Object<'o>,
    memory: &BoundedMemory,
) -> Result<Option<Vec<Object<'o>>>, InputError> {
    let mut drawings = KINDS_THAT_HOLD_DRAWINGS.map(|_| Pieces {
        listed: ChargedList::within(memory),
        length: 0,
    });
    let mut continues = None;
    let mut records = RecordsInOrder::of(workbook);
    while let Some(record) = records.next()? {
        let before_the_drawing = if record.opcode == CONTINUED {
            0
        } else {
            continues = KINDS_THAT_HOLD_DRAWINGS
                .iter()
                .position(|kind| kind.opcode == record.opcode);
            continues
                .and_then(|kind| KINDS_THAT_HOLD_DRAWINGS.get(kind))
                .map_or(0, |kind| kind.bytes_before_the_drawing)
        };
        let Some(drawing) = continues.and_then(|kind| drawings.get_mut(kind)) else {
            continue;
        };
        let at = record.data_at.saturating_add(before_the_drawing);
        let length = record.data_ends_at.saturating_sub(at);
        workbook
            .work()
            .charge_within_the_budget(UNITS_FOR_A_PIECE)?;
        if !drawing.joined_by(at, length) {
            return Ok(None);
        }
    }
    let mut objects = Vec::new();
    for pieces in drawings.into_iter().filter(|pieces| pieces.length > 0) {
        let Some(reading_charged) = ReadingCharged::within(memory, 0) else {
            return Ok(None);
        };
        let records = DrawingRecords {
            workbook: workbook.clone(),
            pieces,
        };
        objects.push(Object::regenerable(
            Box::new(records),
            workbook.work(),
            reading_charged,
        ));
    }
    Ok(Some(objects))
}

struct RecordFound {
    opcode: u16,
    data_at: u64,
    data_ends_at: u64,
}

struct RecordsInOrder<'w, 'o> {
    workbook: &'w Object<'o>,
    block: Vec<u8>,
    block_at: u64,
    at: u64,
}

impl<'w, 'o> RecordsInOrder<'w, 'o> {
    const fn of(workbook: &'w Object<'o>) -> Self {
        Self {
            workbook,
            block: Vec::new(),
            block_at: 0,
            at: 0,
        }
    }

    fn next(&mut self) -> Result<Option<RecordFound>, InputError> {
        self.workbook
            .work()
            .charge_within_the_budget(UNITS_FOR_A_RECORD)?;
        let Some((opcode, length)) = self.header()? else {
            return Ok(None);
        };
        let data_at = self
            .at
            .saturating_add(RECORD_HEADER_BYTES.try_into().unwrap_or(u64::MAX));
        self.at = data_at.saturating_add(u64::from(length));
        Ok(Some(RecordFound {
            opcode,
            data_at,
            data_ends_at: self.at.min(self.workbook.length()),
        }))
    }

    fn header(&mut self) -> Result<Option<(u16, u16)>, InputError> {
        if let Some(header) = self.header_in_the_block() {
            return Ok(Some(header));
        }
        let left = self.workbook.length().saturating_sub(self.at);
        let wanted = usize::try_from(left).unwrap_or(usize::MAX).min(BLOCK_BYTES);
        if wanted < RECORD_HEADER_BYTES {
            return Ok(None);
        }
        self.block.resize(wanted, 0);
        self.block_at = self.at;
        self.workbook.read_at(self.at, &mut self.block)?;
        Ok(self.header_in_the_block())
    }

    fn header_in_the_block(&self) -> Option<(u16, u16)> {
        let from = usize::try_from(self.at.checked_sub(self.block_at)?).ok()?;
        let header = self
            .block
            .get(from..from.checked_add(RECORD_HEADER_BYTES)?)?;
        let fields = Fields::of(header);
        Some((fields.u16_at(0), fields.u16_at(2)))
    }
}

impl DrawingRecords<'_> {
    fn read(&self, offset: u64, into: &mut [u8], reading: Reading) -> Result<(), InputError> {
        let beyond_the_end = InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: self.length(),
        };
        let mut position = offset;
        let mut left = into;
        while !left.is_empty() {
            let Some((at, there)) = u32::try_from(position)
                .ok()
                .and_then(|position| self.pieces.piece_from(position))
                .filter(|(_, there)| *there > 0)
            else {
                return Err(beyond_the_end);
            };
            let now = usize::try_from(there).unwrap_or(usize::MAX).min(left.len());
            let (fresh, rest) = left.split_at_mut(now);
            match reading {
                Reading::First => self.workbook.read_at(at, fresh)?,
                Reading::Again => self.workbook.read_again_at(at, fresh)?,
            }
            position = position.saturating_add(fresh.length());
            left = rest;
        }
        Ok(())
    }
}

impl ObjectBytes for DrawingRecords<'_> {
    fn length(&self) -> u64 {
        u64::from(self.pieces.length)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read(offset, into, Reading::First)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read(offset, into, Reading::Again)
    }
}

impl Regenerable for DrawingRecords<'_> {
    fn release_reading_state(&self) {
        self.workbook.release_reading_state();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        self.workbook.waits_holding_only_its_place()
    }
}

#[cfg(test)]
mod tests;
