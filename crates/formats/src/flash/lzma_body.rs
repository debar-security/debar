use std::io::{ErrorKind, Read};

use debar_platform::input::{InputError, ObjectBytes};
use lzma_rust2::LzmaReader;

use crate::flash::header::HEADER_BYTES;
use crate::flash::pieces::{AfterThePiece, Piece};
use crate::lzma_history::refers_back_beyond_the_window;
use crate::object::Object;

const COMPRESSED_LENGTH_BYTES: u64 = 4;
const PROPERTIES_AT: u64 = HEADER_BYTES + COMPRESSED_LENGTH_BYTES;
const PROPERTIES_BYTES: u64 = 5;
const DATA_AT: u64 = PROPERTIES_AT + PROPERTIES_BYTES;
const BODY_LENGTH_IN_THE_STREAM_BYTES: u64 = 8;
const UNKNOWN_BODY_LENGTH: u64 = u64::MAX;
const LARGEST_PROPERTIES_BYTE: u8 = 224;
const LARGEST_DICTIONARY: u32 = 1 << 30;
const SMALLEST_HISTORY: u64 = 4096;

pub enum LzmaOpening<'o> {
    Body(Box<LzmaBody<'o>>),
    HeaderAlone,
    NoChild,
}

pub struct LzmaBody<'o> {
    reader: LzmaReader<CompressedData<'o>>,
    body_left: Option<u64>,
    history_cut_short: bool,
    history_outgrown: bool,
}

pub fn lzma_body<'o>(
    file: &Object<'o>,
    declared_length: u32,
    largest_history: u64,
) -> Result<LzmaOpening<'o>, InputError> {
    let length = file.length();
    if length <= PROPERTIES_AT {
        return Ok(LzmaOpening::NoChild);
    }
    if length < DATA_AT {
        return Ok(LzmaOpening::HeaderAlone);
    }
    let mut properties = [0u8; 5];
    file.read_at(PROPERTIES_AT, &mut properties)?;
    let [lc_lp_pb, d0, d1, d2, d3] = properties;
    let dictionary = u32::from_le_bytes([d0, d1, d2, d3]);
    let (body_length, data_at) = if declared_length == 0 {
        let Some(sized_data_at) = DATA_AT
            .checked_add(BODY_LENGTH_IN_THE_STREAM_BYTES)
            .filter(|at| *at <= length)
        else {
            return Ok(LzmaOpening::HeaderAlone);
        };
        let mut stated = [0u8; 8];
        file.read_at(DATA_AT, &mut stated)?;
        let stated = u64::from_le_bytes(stated);
        (
            (stated != UNKNOWN_BODY_LENGTH).then_some(stated),
            sized_data_at,
        )
    } else {
        (Some(u64::from(declared_length)), DATA_AT)
    };
    if lc_lp_pb > LARGEST_PROPERTIES_BYTE || dictionary > LARGEST_DICTIONARY {
        return Ok(LzmaOpening::NoChild);
    }
    let history_needed = body_length.map_or(u64::from(dictionary), |body| {
        body.min(u64::from(dictionary))
    });
    let window = history_needed.min(largest_history).max(SMALLEST_HISTORY);
    let Ok(window_bytes) = u32::try_from(window) else {
        return Ok(LzmaOpening::NoChild);
    };
    let data = CompressedData {
        file: file.clone(),
        next_read_at: data_at,
        failure: None,
    };
    let mut reader =
        match LzmaReader::new_with_props(data, UNKNOWN_BODY_LENGTH, lc_lp_pb, window_bytes, None) {
            Ok(reader) => reader,
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => {
                return Ok(LzmaOpening::HeaderAlone);
            }
            Err(_) => return Ok(LzmaOpening::NoChild),
        };
    reader.set_defer_errors(true);
    Ok(LzmaOpening::Body(Box::new(LzmaBody {
        reader,
        body_left: body_length,
        history_cut_short: window < history_needed,
        history_outgrown: false,
    })))
}

impl LzmaBody<'_> {
    pub const fn history_outgrown(&self) -> bool {
        self.history_outgrown
    }

    pub fn next_piece(&mut self, into: &mut [u8]) -> Result<Piece, InputError> {
        let wanted = self.body_left.map_or(into.len(), |left| {
            usize::try_from(left).unwrap_or(usize::MAX).min(into.len())
        });
        let mut filled = 0usize;
        let mut after = AfterThePiece::More;
        while let Some(room) = into.get_mut(filled..wanted).filter(|room| !room.is_empty()) {
            match self.reader.read(room) {
                Ok(0) => {
                    after = AfterThePiece::Ended;
                    break;
                }
                Ok(read) => filled = filled.saturating_add(read),
                Err(error) => {
                    if let Some(failure) = self.reader.inner_mut().failure.take() {
                        return Err(failure);
                    }
                    if error.kind() == ErrorKind::UnexpectedEof {
                        after = AfterThePiece::Ended;
                        break;
                    }
                    self.history_outgrown =
                        self.history_cut_short && refers_back_beyond_the_window(&error);
                    return Ok(Piece {
                        length: 0,
                        after: AfterThePiece::Damaged {
                            at: self.reader.inner().next_read_at,
                        },
                    });
                }
            }
        }
        if let Some(left) = &mut self.body_left {
            *left = left.saturating_sub(u64::try_from(filled).unwrap_or(u64::MAX));
            if *left == 0 {
                after = AfterThePiece::Ended;
            }
        }
        Ok(Piece {
            length: filled,
            after,
        })
    }
}

struct CompressedData<'o> {
    file: Object<'o>,
    next_read_at: u64,
    failure: Option<InputError>,
}

impl Read for CompressedData<'_> {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let left = self.file.length().saturating_sub(self.next_read_at);
        let take = usize::try_from(left).unwrap_or(usize::MAX).min(into.len());
        let Some(slot) = into.get_mut(..take) else {
            return Ok(0);
        };
        if let Err(failure) = self.file.read_at(self.next_read_at, slot) {
            self.failure = Some(failure);
            return Err(std::io::Error::other(
                "the compressed data could not be read",
            ));
        }
        self.next_read_at = self
            .next_read_at
            .saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
        Ok(take)
    }
}
