#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;

use debar_formats::{DeflateDecoder, DeflateStop};
use debar_matching::WorkMeter;
use flate2::Compression;
use flate2::write::ZlibEncoder;

const STREAMS: u32 = 120;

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
    let length = usize::try_from(sequence.below(120_000)).unwrap();
    let mut body = Vec::with_capacity(length);
    while body.len() < length {
        match sequence.below(4) {
            0 => body.push(u8::try_from(sequence.below(256)).unwrap()),
            1 => {
                let byte = u8::try_from(sequence.below(256)).unwrap();
                let run = usize::try_from(sequence.below(600)).unwrap();
                body.extend(std::iter::repeat_n(byte, run));
            }
            2 if !body.is_empty() => {
                let reach = u64::try_from(body.len().min(40_000)).unwrap();
                let back = usize::try_from(sequence.below(reach)).unwrap();
                let run = usize::try_from(sequence.below(300)).unwrap();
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

fn ours(stream: &[u8], piece: usize, room: usize) -> (Vec<u8>, DeflateStop) {
    let mut decoder = DeflateDecoder::zlib(WorkMeter::unlimited());
    let mut output = Vec::new();
    let mut held = Vec::new();
    let mut fed = 0;
    loop {
        let end = (fed + piece).min(stream.len());
        held.extend_from_slice(&stream[fed..end]);
        fed = end;
        let result = decoder.decode(&held, &mut output, room);
        held.drain(..result.used);
        match result.stop {
            DeflateStop::InputShort if fed < stream.len() => {}
            DeflateStop::OutputFull => {}
            ended => return (output, ended),
        }
    }
}

#[test]
fn the_decoder_gives_what_the_crate_compressed_on_well_formed_streams() {
    let mut sequence = Sequence(0x2545_f491_4f6c_dd1d);
    for stream_number in 0..STREAMS {
        let body = body(&mut sequence);
        let level = u32::try_from(sequence.below(10)).unwrap();
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(level));
        let mut written = 0;
        while written < body.len() {
            let next =
                (written + usize::try_from(sequence.below(50_000)).unwrap() + 1).min(body.len());
            encoder.write_all(&body[written..next]).unwrap();
            if sequence.below(3) == 0 {
                encoder.flush().unwrap();
            }
            written = next;
        }
        let stream = encoder.finish().unwrap();
        let piece = usize::try_from(sequence.below(9000)).unwrap() + 1;
        let room = usize::try_from(sequence.below(9000)).unwrap() + 1;
        let (output, stop) = ours(&stream, piece, room);

        let case = format!(
            "stream {stream_number}: {} bytes at level {level}",
            body.len()
        );
        assert_eq!(stop, DeflateStop::StreamEnd, "{case}");
        assert_eq!(output.len(), body.len(), "{case}");
        assert_eq!(output, body, "{case}");
    }
}
