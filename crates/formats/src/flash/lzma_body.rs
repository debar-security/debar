use debar_platform::input::{InputError, ObjectBytes};

use crate::flash::header::HEADER_BYTES;
use crate::flash::steps::{AfterTheStep, DECODING_STEP_BYTES, Step};
use crate::lzma_decoder::{LzmaDecoder, LzmaProperties, LzmaStop};
use crate::object::Object;

const COMPRESSED_LENGTH_BYTES: u64 = 4;
const READS_START_AT: u64 = HEADER_BYTES + COMPRESSED_LENGTH_BYTES;
const PROPERTIES_BYTES: u64 = 5;
const DATA_AT: u64 = READS_START_AT + PROPERTIES_BYTES;
const BODY_LENGTH_IN_THE_STREAM_BYTES: u64 = 8;
const UNKNOWN_BODY_LENGTH: u64 = u64::MAX;
const READ_BYTES: u64 = 8192;
const LARGEST_DICTIONARY: u32 = 1 << 30;
const SMALLEST_HISTORY: u64 = 4096;

pub enum LzmaOpening<'o> {
    Body(Box<LzmaBody<'o>>),
    HeaderAlone,
    NoChild,
}

pub struct LzmaBody<'o> {
    file: Object<'o>,
    data_at: u64,
    next_read_at: u64,
    in_hand: Vec<u8>,
    needs_a_read: bool,
    decoder: LzmaDecoder,
    body_left: Option<u64>,
    expected_body: Option<u64>,
    decoded: Vec<u8>,
    history_outgrown: bool,
}

pub fn lzma_body<'o>(
    file: &Object<'o>,
    declared_length: u32,
    largest_history: u64,
) -> Result<LzmaOpening<'o>, InputError> {
    let length = file.length();
    if length <= READS_START_AT {
        return Ok(LzmaOpening::NoChild);
    }
    if length < DATA_AT {
        return Ok(LzmaOpening::HeaderAlone);
    }
    let mut properties = [0u8; 5];
    file.read_at(READS_START_AT, &mut properties)?;
    let [lc_lp_pb, d0, d1, d2, d3] = properties;
    let dictionary = u32::from_le_bytes([d0, d1, d2, d3]);
    let Some(properties) =
        LzmaProperties::read(lc_lp_pb, dictionary).filter(|_| dictionary <= LARGEST_DICTIONARY)
    else {
        return Ok(LzmaOpening::NoChild);
    };
    let (body_length, data_at) = if declared_length == 0 {
        let sized_data_at = DATA_AT.saturating_add(BODY_LENGTH_IN_THE_STREAM_BYTES);
        if sized_data_at > length {
            return Ok(LzmaOpening::HeaderAlone);
        }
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
    let history_needed = body_length.map_or(u64::from(dictionary), |body| {
        body.min(u64::from(dictionary))
    });
    let history = history_needed
        .max(SMALLEST_HISTORY)
        .min(largest_history.max(SMALLEST_HISTORY));
    let Ok(history_bytes) = usize::try_from(history) else {
        return Ok(LzmaOpening::NoChild);
    };
    Ok(LzmaOpening::Body(Box::new(LzmaBody {
        file: file.clone(),
        data_at,
        next_read_at: READS_START_AT,
        in_hand: Vec::new(),
        needs_a_read: true,
        decoder: LzmaDecoder::new(properties, history_bytes),
        body_left: body_length,
        expected_body: u64::from(declared_length).checked_sub(HEADER_BYTES),
        decoded: Vec::with_capacity(DECODING_STEP_BYTES),
        history_outgrown: false,
    })))
}

impl LzmaBody<'_> {
    pub const fn history_outgrown(&self) -> bool {
        self.history_outgrown
    }

    pub fn next_step(&mut self) -> Result<Step<'_>, InputError> {
        self.decoded.clear();
        if self.body_left == Some(0) {
            return Ok(self.step(AfterTheStep::Ended));
        }
        if self.needs_a_read {
            if self.next_read_at >= self.file.length() {
                let after = self.ended_by_the_input();
                return Ok(self.step(after));
            }
            self.read_the_next_piece()?;
        }
        let room = self.body_left.map_or(DECODING_STEP_BYTES, |left| {
            usize::try_from(left).map_or(DECODING_STEP_BYTES, |left| left.min(DECODING_STEP_BYTES))
        });
        let began_at = self.decoder.produced();
        let result = self.decoder.decode(&self.in_hand, &mut self.decoded, room);
        self.in_hand
            .drain(..result.consumed.min(self.in_hand.len()));
        let after = match result.stop {
            LzmaStop::OutputFull => AfterTheStep::More,
            LzmaStop::InputShort => {
                self.needs_a_read = true;
                if self.next_read_at >= self.file.length() {
                    self.ended_by_the_input()
                } else {
                    AfterTheStep::More
                }
            }
            LzmaStop::EndMarker => AfterTheStep::Ended,
            LzmaStop::Corrupt => {
                let kept = self.decoder.pass_began_at().saturating_sub(began_at);
                self.decoded
                    .truncate(usize::try_from(kept).unwrap_or(usize::MAX));
                self.damaged()
            }
            LzmaStop::HistoryOutgrown => {
                self.history_outgrown = true;
                self.damaged()
            }
        };
        if let Some(left) = &mut self.body_left {
            *left = left.saturating_sub(u64::try_from(self.decoded.len()).unwrap_or(u64::MAX));
        }
        let after = if self.body_left == Some(0) && after == AfterTheStep::More {
            AfterTheStep::Ended
        } else {
            after
        };
        Ok(self.step(after))
    }

    fn read_the_next_piece(&mut self) -> Result<(), InputError> {
        let read_end = self
            .next_read_at
            .saturating_add(READ_BYTES)
            .min(self.file.length());
        let from = self.next_read_at.max(self.data_at).min(read_end);
        let mut piece = vec![0u8; usize::try_from(read_end.saturating_sub(from)).unwrap_or(0)];
        self.file.read_at(from, &mut piece)?;
        self.in_hand.extend_from_slice(&piece);
        self.next_read_at = read_end;
        self.needs_a_read = false;
        Ok(())
    }

    fn ended_by_the_input(&self) -> AfterTheStep {
        let short_of_the_declared_body = self
            .expected_body
            .is_some_and(|expected| self.decoder.produced() < expected);
        if short_of_the_declared_body {
            AfterTheStep::CutShort {
                at: self.file.length(),
            }
        } else {
            AfterTheStep::Ended
        }
    }

    fn damaged(&self) -> AfterTheStep {
        AfterTheStep::Damaged {
            at: self
                .next_read_at
                .saturating_sub(u64::try_from(self.in_hand.len()).unwrap_or(u64::MAX)),
        }
    }

    fn step(&self, after: AfterTheStep) -> Step<'_> {
        Step {
            bytes: &self.decoded,
            after,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use std::io;

    use debar_matching::WorkMeter;
    use debar_platform::input::{InputError, ObjectBytes};

    use super::{LzmaOpening, lzma_body};
    use crate::object::Object;

    const LARGEST_HISTORY: u64 = 1 << 20;

    struct FailingFrom {
        bytes: Vec<u8>,
        failing_from: u64,
    }

    impl ObjectBytes for FailingFrom {
        fn length(&self) -> u64 {
            u64::try_from(self.bytes.len()).unwrap()
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            let end = offset + u64::try_from(into.len()).unwrap();
            if end > self.failing_from {
                return Err(InputError::Unreadable {
                    offset,
                    reason: io::Error::other("the source failed"),
                });
            }
            let start = usize::try_from(offset).unwrap();
            into.copy_from_slice(&self.bytes[start..start + into.len()]);
            Ok(())
        }
    }

    fn lzma_file(properties: u8) -> Vec<u8> {
        let mut file = b"ZWS\x0a".to_vec();
        file.extend_from_slice(&1000u32.to_le_bytes());
        file.extend_from_slice(&100u32.to_le_bytes());
        file.push(properties);
        file.extend_from_slice(&(1u32 << 16).to_le_bytes());
        file.extend_from_slice(&[0; 100]);
        file
    }

    fn opened(source: &FailingFrom) -> Result<&'static str, InputError> {
        let file = Object::borrowed(source, WorkMeter::unlimited());
        Ok(match lzma_body(&file, 1000, LARGEST_HISTORY)? {
            LzmaOpening::Body(mut body) => {
                body.next_step()?;
                "a body"
            }
            LzmaOpening::HeaderAlone => "the header alone",
            LzmaOpening::NoChild => "no child",
        })
    }

    #[test]
    fn a_source_failing_under_the_properties_fails_the_opening_whatever_they_hold() {
        for properties in [0x5D, 225] {
            let source = FailingFrom {
                bytes: lzma_file(properties),
                failing_from: 14,
            };
            assert!(
                matches!(opened(&source), Err(InputError::Unreadable { .. })),
                "properties {properties:#x}"
            );
        }
    }

    #[test]
    fn a_source_failing_under_the_data_fails_the_decoding() {
        let source = FailingFrom {
            bytes: lzma_file(0x5D),
            failing_from: 40,
        };
        assert!(matches!(
            opened(&source),
            Err(InputError::Unreadable { .. })
        ));
    }

    #[test]
    fn refused_properties_on_a_readable_source_give_no_child() {
        let source = FailingFrom {
            bytes: lzma_file(225),
            failing_from: u64::MAX,
        };
        assert_eq!(opened(&source).unwrap(), "no child");
    }
}
