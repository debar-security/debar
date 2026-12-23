use debar_platform::input::{InputError, ObjectBytes as _};

use crate::hfs_plus::volume::{HEADER_AT, HEADER_BYTES, Volume};
use crate::module::ObjectWindow;
use crate::object::Object;

const SPARE_HEADER_FROM_THE_END: u64 = 1024;
const BYTES_READ_AT_ONCE: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub struct BytesSetAside {
    left: [ObjectWindow; 5],
    next: usize,
}

impl BytesSetAside {
    pub fn of(object: &Object<'_>, volume: &Volume) -> Self {
        let [header, spare_header] = both_headers(volume);
        let block_size = u64::from(volume.block_size);
        let volume_ends_at = volume.length();
        let last_blocks_start_at = volume.block_holding(spare_header.offset);
        let between = |from: u64, to: u64| {
            let from = from.min(object.length());
            ObjectWindow {
                offset: from,
                length: to.min(object.length()).saturating_sub(from),
            }
        };
        Self {
            left: [
                between(0, header.offset),
                between(header.end(), header.end().next_multiple_of(block_size)),
                between(
                    last_blocks_start_at
                        .saturating_mul(block_size)
                        .max(header.end()),
                    spare_header.offset,
                ),
                between(spare_header.end().max(header.end()), volume_ends_at),
                between(volume_ends_at.max(header.end()), object.length()),
            ],
            next: 0,
        }
    }

    pub fn next(&mut self, object: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
        while let Some(window) = self.left.get(self.next).copied() {
            self.next = self.next.saturating_add(1);
            if holds_more_than_one_byte_value(object, window)? {
                return Ok(Some(window));
            }
        }
        Ok(None)
    }
}

pub fn both_headers(volume: &Volume) -> [ObjectWindow; 2] {
    let length = u64::try_from(HEADER_BYTES).unwrap_or(0);
    [
        ObjectWindow {
            offset: HEADER_AT,
            length,
        },
        ObjectWindow {
            offset: volume.length().saturating_sub(SPARE_HEADER_FROM_THE_END),
            length,
        },
    ]
}

pub fn holds_more_than_one_byte_value(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<bool, InputError> {
    let mut piece = vec![0u8; BYTES_READ_AT_ONCE];
    let mut at = window.offset;
    let mut value = None;
    while at < window.end() {
        let length = usize::try_from(window.end().saturating_sub(at))
            .unwrap_or(usize::MAX)
            .min(BYTES_READ_AT_ONCE);
        let piece = piece.get_mut(..length).unwrap_or_default();
        object.read_at(at, piece)?;
        let first = *value.get_or_insert(piece.first().copied().unwrap_or(0));
        if piece.iter().any(|byte| *byte != first) {
            return Ok(true);
        }
        at = at.saturating_add(piece.length());
    }
    Ok(false)
}
