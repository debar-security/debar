use debar_platform::input::InputError;

use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::flash::header::HEADER_BYTES;
use crate::flash::steps::{AfterTheStep, DECODING_STEP_BYTES, FedInput, Step};
use crate::object::Object;

pub struct ZlibBody<'o> {
    input: FedInput<'o>,
    decoder: DeflateDecoder,
    inflated: Vec<u8>,
}

impl<'o> ZlibBody<'o> {
    pub fn new(file: Object<'o>) -> Self {
        Self {
            decoder: DeflateDecoder::zlib(file.work()),
            input: FedInput::from(file, HEADER_BYTES),
            inflated: Vec::with_capacity(DECODING_STEP_BYTES),
        }
    }

    pub fn ends_at(&self) -> u64 {
        self.input.taken()
    }

    pub fn next_step(&mut self) -> Result<Step<'_>, InputError> {
        self.inflated.clear();
        let pending = self.input.pending()?;
        if pending.is_empty() {
            return Ok(Step {
                bytes: &[],
                after: AfterTheStep::CutShort {
                    at: self.input.taken(),
                },
            });
        }
        let decoded = self
            .decoder
            .decode(pending, &mut self.inflated, DECODING_STEP_BYTES);
        self.input.consume(decoded.used);
        let at = self.input.taken();
        let after = match decoded.stop {
            DeflateStop::StreamEnd => AfterTheStep::Ended,
            DeflateStop::OutputFull | DeflateStop::InputShort => AfterTheStep::More,
            DeflateStop::Corrupt | DeflateStop::NeedsADictionary => AfterTheStep::Damaged { at },
            DeflateStop::WorkSpent => return Err(InputError::WorkSpent),
        };
        Ok(Step {
            bytes: &self.inflated,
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
    use flate2::Compression;
    use flate2::write::{DeflateEncoder, ZlibEncoder};

    use super::ZlibBody;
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
    fn a_whole_stream_ends_with_its_body_whatever_its_length() {
        for length in [1, 8191, 8192, 8193, 70_000, 108_890] {
            let body: Vec<u8> = body().into_iter().cycle().take(length).collect();
            let (output, after) = inflated(&file_of(&zlib(&body)));
            assert_eq!(output.len(), body.len(), "{length}");
            assert_eq!(output, body, "{length}");
            assert_eq!(after, AfterTheStep::Ended, "{length}");
        }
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
    fn a_wrong_check_value_is_damage_after_the_whole_body() {
        let body = body();
        let mut stream = zlib(&body);
        let check_at = stream.len() - 4;
        stream[check_at..].fill(0);
        let (output, after) = inflated(&file_of(&stream));
        assert_eq!(output, body);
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
}
