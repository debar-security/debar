#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::{Read as _, Write as _};

use debar_formats::{LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop};
use lzma_rust2::{LzmaOptions, LzmaReader, LzmaWriter};

const STREAMS: u32 = 120;
const BOUNDS: LzmaBounds = LzmaBounds {
    most_output: u64::MAX,
    largest_history: 1 << 20,
};
const DICTIONARIES: [u32; 3] = [4096, 1 << 16, 1 << 20];

struct Sequence(u64);

impl Sequence {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn body(sequence: &mut Sequence) -> Vec<u8> {
    let length = usize::try_from(sequence.below(40_000)).unwrap();
    let mut body = Vec::with_capacity(length);
    while body.len() < length {
        match sequence.below(4) {
            0 => body.push(u8::try_from(sequence.below(256)).unwrap()),
            1 => {
                let byte = u8::try_from(sequence.below(256)).unwrap();
                let run = usize::try_from(sequence.below(300)).unwrap();
                body.extend(std::iter::repeat_n(byte, run));
            }
            2 if !body.is_empty() => {
                let back =
                    usize::try_from(sequence.below(u64::try_from(body.len()).unwrap())).unwrap();
                let run = usize::try_from(sequence.below(200)).unwrap();
                let start = body.len() - 1 - back;
                for at in 0..run {
                    body.push(body[start + at % (back + 1)]);
                }
            }
            _ => body.extend_from_slice(format!("word {} ", sequence.below(1000)).as_bytes()),
        }
    }
    body.truncate(length);
    body
}

fn ours(properties: LzmaProperties, stream: &[u8], piece: usize) -> (Vec<u8>, LzmaStop) {
    let mut decoder = LzmaDecoder::new(properties, BOUNDS).unwrap();
    let mut output = Vec::new();
    let mut held = Vec::new();
    let mut fed = 0;
    loop {
        let end = (fed + piece).min(stream.len());
        held.extend_from_slice(&stream[fed..end]);
        fed = end;
        let result = decoder.decode(&held, &mut output, usize::MAX);
        held.drain(..result.consumed);
        match result.stop {
            LzmaStop::InputShort if fed < stream.len() => {}
            ended => return (output, ended),
        }
    }
}

#[test]
fn the_decoder_gives_what_the_crate_gives_on_well_formed_streams() {
    let mut sequence = Sequence(0x9e37_79b9_7f4a_7c15);
    for stream_number in 0..STREAMS {
        let body = body(&mut sequence);
        let mut options = LzmaOptions::with_preset(u32::try_from(sequence.below(10)).unwrap());
        options.lc = u32::try_from(sequence.below(5)).unwrap();
        options.lp = u32::try_from(sequence.below(5 - u64::from(options.lc).min(4))).unwrap();
        options.pb = u32::try_from(sequence.below(5)).unwrap();
        options.dict_size = DICTIONARIES[usize::try_from(sequence.below(3)).unwrap()];
        let end_marker = sequence.below(2) == 0;
        let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, end_marker).unwrap();
        let props = writer.props();
        writer.write_all(&body).unwrap();
        let stream = writer.finish().unwrap();

        let mut crate_output = Vec::new();
        LzmaReader::new_with_props(
            &stream[..],
            u64::try_from(body.len()).unwrap(),
            props,
            options.dict_size,
            None,
        )
        .unwrap()
        .read_to_end(&mut crate_output)
        .unwrap();
        let properties = LzmaProperties::read(props, options.dict_size).unwrap();
        let piece = usize::try_from(sequence.below(9000)).unwrap() + 1;
        let (output, stop) = ours(properties, &stream, piece);

        let case = format!(
            "stream {stream_number}: {} bytes, marker {end_marker}",
            body.len()
        );
        assert_eq!(crate_output, body, "{case}: the crate");
        if end_marker {
            assert_eq!(stop, LzmaStop::EndMarker, "{case}");
            assert_eq!(output, crate_output, "{case}");
        } else {
            assert_eq!(stop, LzmaStop::InputShort, "{case}");
            assert!(
                output.len() >= crate_output.len(),
                "{case}: {} decoded",
                output.len()
            );
            assert_eq!(output[..crate_output.len()], crate_output[..], "{case}");
        }
    }
}
