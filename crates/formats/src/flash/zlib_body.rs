use debar_platform::input::InputError;
use flate2::{Decompress, DecompressError, FlushDecompress, Status};

use crate::flash::header::HEADER_BYTES;
use crate::flash::steps::{AfterTheStep, DECODING_STEP_BYTES, FedInput, Step};
use crate::object::Object;

const ZLIB_HEADER: bool = true;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inflation {
    StreamEnded,
    Progressed,
    Stalled,
    NeedsADictionary,
    Corrupt,
}

fn inflation(outcome: &Result<Status, DecompressError>, progressed: bool) -> Inflation {
    match outcome {
        Ok(Status::StreamEnd) => Inflation::StreamEnded,
        Ok(Status::Ok | Status::BufError) if progressed => Inflation::Progressed,
        Ok(Status::Ok | Status::BufError) => Inflation::Stalled,
        Err(error) => match error.needs_dictionary() {
            Some(_) => Inflation::NeedsADictionary,
            None => Inflation::Corrupt,
        },
    }
}

pub struct ZlibBody<'o> {
    input: FedInput<'o>,
    inflater: Decompress,
    inflated: Vec<u8>,
}

impl<'o> ZlibBody<'o> {
    pub fn new(file: Object<'o>) -> Self {
        Self {
            input: FedInput::from(file, HEADER_BYTES),
            inflater: Decompress::new(ZLIB_HEADER),
            inflated: vec![0; DECODING_STEP_BYTES],
        }
    }

    pub fn next_step(&mut self) -> Result<Step<'_>, InputError> {
        let pending = self.input.pending()?;
        let input_ended = pending.is_empty();
        let in_before = self.inflater.total_in();
        let out_before = self.inflater.total_out();
        let outcome = self
            .inflater
            .decompress(pending, &mut self.inflated, FlushDecompress::Sync);
        let consumed = self.inflater.total_in().saturating_sub(in_before);
        let made = self.inflater.total_out().saturating_sub(out_before);
        self.input
            .consume(usize::try_from(consumed).unwrap_or(usize::MAX));
        let at = self.input.taken();
        let after = match inflation(&outcome, consumed > 0 || made > 0) {
            Inflation::StreamEnded => AfterTheStep::Ended,
            Inflation::Progressed => AfterTheStep::More,
            Inflation::Stalled if input_ended => AfterTheStep::CutShort { at },
            Inflation::Stalled | Inflation::NeedsADictionary | Inflation::Corrupt => {
                AfterTheStep::Damaged { at }
            }
        };
        let length = usize::try_from(made)
            .unwrap_or(usize::MAX)
            .min(self.inflated.len());
        Ok(Step {
            bytes: self.inflated.get(..length).unwrap_or_default(),
            after,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use std::io::Write as _;

    use debar_matching::WorkMeter;
    use flate2::write::{DeflateEncoder, ZlibEncoder};
    use flate2::{Compression, Decompress, FlushDecompress, Status};

    use super::{Inflation, ZlibBody, inflation};
    use crate::flash::steps::AfterTheStep;
    use crate::object::Object;

    fn body() -> Vec<u8> {
        (0..20_000u32)
            .flat_map(|at| format!("{at} ").into_bytes())
            .collect()
    }

    fn zlib(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn file_of(stream: &[u8]) -> Vec<u8> {
        [b"CWS\x0a\0\0\0\0".as_slice(), stream].concat()
    }

    fn inflated(file: &[u8]) -> (Vec<u8>, AfterTheStep) {
        let object = Object::held(file.to_vec(), WorkMeter::unlimited());
        let mut body = ZlibBody::new(object);
        let mut output = Vec::new();
        loop {
            let step = body.next_step().unwrap();
            output.extend_from_slice(step.bytes);
            if step.after != AfterTheStep::More {
                return (output, step.after);
            }
        }
    }

    #[test]
    fn a_whole_stream_ends_with_its_body() {
        let body = body();
        let (output, after) = inflated(&file_of(&zlib(&body)));
        let first_difference = output.iter().zip(&body).position(|(a, b)| a != b);
        assert_eq!((output.len(), first_difference), (body.len(), None));
        assert_eq!(output, body);
        assert_eq!(after, AfterTheStep::Ended);
    }

    #[test]
    fn bytes_after_the_stream_are_not_part_of_the_body() {
        let body = body();
        let file = [file_of(&zlib(&body)), b"trailing".to_vec()].concat();
        let (output, after) = inflated(&file);
        assert_eq!(output, body);
        assert_eq!(after, AfterTheStep::Ended);
    }

    #[test]
    fn a_stream_that_ends_early_is_cut_short_after_what_it_inflated() {
        let body = body();
        let stream = zlib(&body);
        let (output, after) = inflated(&file_of(&stream[..stream.len() / 2]));
        assert!(!output.is_empty() && body.starts_with(&output));
        assert!(matches!(after, AfterTheStep::CutShort { .. }), "{after:?}");
    }

    #[test]
    fn a_file_with_no_stream_is_cut_short_with_nothing_inflated() {
        let (output, after) = inflated(&file_of(&[]));
        assert_eq!(output, Vec::<u8>::new());
        assert!(matches!(after, AfterTheStep::CutShort { .. }), "{after:?}");
    }

    #[test]
    fn a_corrupt_stream_is_damaged_after_what_it_inflated() {
        let body = body();
        let mut flushed = ZlibEncoder::new(Vec::new(), Compression::best());
        flushed.write_all(&body[..1500]).unwrap();
        flushed.flush().unwrap();
        let stream = [flushed.get_ref().clone(), vec![0xff; 64]].concat();
        let (output, after) = inflated(&file_of(&stream));
        assert_eq!(output, body[..1500]);
        assert!(matches!(after, AfterTheStep::Damaged { .. }), "{after:?}");
    }

    #[test]
    fn a_stream_without_a_zlib_header_is_damaged_with_nothing_inflated() {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&body()).unwrap();
        let (output, after) = inflated(&file_of(&encoder.finish().unwrap()));
        assert_eq!(output, Vec::<u8>::new());
        assert!(matches!(after, AfterTheStep::Damaged { .. }), "{after:?}");
    }

    #[test]
    fn a_stream_needing_a_preset_dictionary_is_damaged_with_nothing_inflated() {
        let stream = [0x78, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00];
        let (output, after) = inflated(&file_of(&stream));
        assert_eq!(output, Vec::<u8>::new());
        assert!(matches!(after, AfterTheStep::Damaged { .. }), "{after:?}");
    }

    #[test]
    fn output_the_decoder_still_holds_when_the_input_ends_is_inflated() {
        for length in [1, 8191, 8192, 8193, 70_000, 108_890] {
            let body: Vec<u8> = body().into_iter().cycle().take(length).collect();
            let (output, after) = inflated(&file_of(&zlib(&body)));
            assert_eq!(output.len(), body.len(), "{length}");
            assert_eq!(output, body, "{length}");
            assert_eq!(after, AfterTheStep::Ended, "{length}");
        }
    }

    #[test]
    fn every_decoder_status_without_progress_is_a_stall_and_with_progress_goes_on() {
        assert_eq!(inflation(&Ok(Status::Ok), false), Inflation::Stalled);
        assert_eq!(inflation(&Ok(Status::BufError), false), Inflation::Stalled);
        assert_eq!(inflation(&Ok(Status::Ok), true), Inflation::Progressed);
        assert_eq!(
            inflation(&Ok(Status::BufError), true),
            Inflation::Progressed
        );
        assert_eq!(
            inflation(&Ok(Status::StreamEnd), false),
            Inflation::StreamEnded
        );
        let mut out = [0u8; 64];
        let mut inflater = Decompress::new(true);
        let corrupt =
            inflater.decompress(&[0x78, 0x9c, 0xff, 0xff], &mut out, FlushDecompress::Sync);
        assert_eq!(inflation(&corrupt, false), Inflation::Corrupt);
    }
}
