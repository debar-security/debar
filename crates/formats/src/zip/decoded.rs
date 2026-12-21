use debar_platform::input::InputError;

use crate::byte_store::{DiscardedOutput, Production, write_within};
use crate::bzip2_stream::Bzip2;
use crate::compressed_bits::CompressedBytes;
use crate::decoded_window::DecodedWindow;
use crate::decoding::{Decoding, Filled};
use crate::inflater::{Inflated, InflatedFormat, Inflater};
use crate::limits::Extent;
use crate::module::ModuleError;
use crate::object::Object;
use crate::zip::deflate64::Deflate64;
use crate::zip::imploded::{Imploded, ImplodedShape};

const DECODED_WINDOW_BYTES: usize = 64 * 1024;

const OUTPUT_BUFFER_BYTES: u64 = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Deflate,
    Deflate64,
    Bzip2,
    Implode(ImplodedShape),
}

pub enum Decoded {
    Failed,
    Kept { length: u64 },
}

pub fn decode(
    method: Method,
    compressed: &Object<'_>,
    largest_file: Option<u64>,
    production: &mut dyn Production,
    most_written: u64,
) -> Result<(Decoded, Extent), ModuleError> {
    let whole_buffers_allowed = largest_file.map(|largest| {
        largest
            .checked_div(OUTPUT_BUFFER_BYTES)
            .unwrap_or(0)
            .saturating_mul(OUTPUT_BUFFER_BYTES)
    });
    let decoded_at_most = whole_buffers_allowed.map_or(u64::MAX, |allowed| {
        allowed.saturating_add(OUTPUT_BUFFER_BYTES)
    });
    let kept_as_decoded = whole_buffers_allowed.unwrap_or(u64::MAX);
    let dropped = DiscardedOutput::charging(compressed.work());
    let mut stream = Stream::new(method, compressed.clone(), decoded_at_most);
    let mut past_what_is_kept_as_decoded = Vec::new();
    let mut window = DecodedWindow::growing_to(DECODED_WINDOW_BYTES);
    loop {
        let before = stream.produced;
        let produced = stream.next_bytes(window.room())?;
        let fresh = window.filled(produced);
        if fresh.is_empty() {
            break;
        }
        let kept_now = usize::try_from(kept_as_decoded.saturating_sub(before))
            .unwrap_or(usize::MAX)
            .min(fresh.len());
        let (now, later) = fresh.split_at(kept_now);
        kept_within(production, now, most_written, &dropped)?;
        past_what_is_kept_as_decoded.extend_from_slice(later);
        window.grow_if_filled(produced);
    }
    if stream.failed {
        dropped.discard(u64::try_from(past_what_is_kept_as_decoded.len()).unwrap_or(u64::MAX))?;
        return Ok((Decoded::Failed, Extent::Whole));
    }
    let (length, extent) = match (largest_file, whole_buffers_allowed) {
        (Some(largest), Some(allowed)) if stream.produced > largest => {
            dropped
                .discard(u64::try_from(past_what_is_kept_as_decoded.len()).unwrap_or(u64::MAX))?;
            (
                allowed,
                Extent::Cut {
                    dropped_bytes_end_at: stream.produced,
                },
            )
        }
        _ => {
            kept_within(
                production,
                &past_what_is_kept_as_decoded,
                most_written,
                &dropped,
            )?;
            (stream.produced, Extent::Whole)
        }
    };
    Ok((Decoded::Kept { length }, extent))
}

fn kept_within(
    production: &mut dyn Production,
    bytes: &[u8],
    most_written: u64,
    dropped: &DiscardedOutput,
) -> Result<(), ModuleError> {
    let before = production.length();
    write_within(production, bytes, most_written)?;
    let written = production.length().saturating_sub(before);
    dropped.discard(
        u64::try_from(bytes.len())
            .unwrap_or(u64::MAX)
            .saturating_sub(written),
    )?;
    Ok(())
}

struct Stream<'o> {
    decoder: Decoder<'o>,
    produced: u64,
    most_produced: u64,
    ended: bool,
    failed: bool,
}

enum Decoder<'o> {
    Deflate(Deflate<'o>),
    Deflate64(Box<Deflate64<'o>>),
    Bzip2(Box<Bzip2<'o>>),
    Implode(Box<Imploded<'o>>),
}

impl<'o> Stream<'o> {
    fn new(method: Method, compressed: Object<'o>, most_produced: u64) -> Self {
        let decoder = match method {
            Method::Deflate => Decoder::Deflate(Deflate::new(compressed)),
            Method::Deflate64 => Decoder::Deflate64(Box::new(Deflate64::new(compressed))),
            Method::Bzip2 => Decoder::Bzip2(Box::new(Bzip2::new(compressed))),
            Method::Implode(shape) => Decoder::Implode(Box::new(Imploded::new(compressed, shape))),
        };
        Self {
            decoder,
            produced: 0,
            most_produced,
            ended: false,
            failed: false,
        }
    }

    fn next_bytes(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
        let room = usize::try_from(self.most_produced.saturating_sub(self.produced))
            .unwrap_or(usize::MAX)
            .min(into.len());
        let Some(into) = into.get_mut(..room) else {
            return Ok(0);
        };
        let mut written = 0usize;
        while !self.ended {
            let Some(rest) = into.get_mut(written..).filter(|rest| !rest.is_empty()) else {
                break;
            };
            let filled = match &mut self.decoder {
                Decoder::Deflate(decoder) => decoder.fill(rest)?,
                Decoder::Deflate64(decoder) => decoder.fill(rest)?,
                Decoder::Bzip2(decoder) => decoder.fill(rest)?,
                Decoder::Implode(decoder) => decoder.fill(rest)?,
            };
            written = written.saturating_add(filled.written);
            match filled.decoding {
                Decoding::Going => {}
                Decoding::Ended => self.ended = true,
                Decoding::Failed => {
                    self.ended = true;
                    self.failed = true;
                }
            }
        }
        self.produced = self
            .produced
            .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
        Ok(written)
    }
}

struct Deflate<'o> {
    input: CompressedBytes<'o>,
    decoder: Box<Inflater>,
}

impl<'o> Deflate<'o> {
    fn new(compressed: Object<'o>) -> Self {
        Self {
            decoder: Box::new(Inflater::new(InflatedFormat::Raw, compressed.work())),
            input: CompressedBytes::new(compressed),
        }
    }

    fn fill(&mut self, into: &mut [u8]) -> Result<Filled, InputError> {
        let input = self.input.unused()?;
        if input.is_empty() && !self.decoder.holds_output() {
            return Ok(Filled {
                written: 0,
                decoding: Decoding::Ended,
            });
        }
        let in_before = self.decoder.total_in();
        let out_before = self.decoder.total_out();
        let outcome = self.decoder.inflate(input, into);
        let consumed = self.decoder.total_in().saturating_sub(in_before);
        let made = self.decoder.total_out().saturating_sub(out_before);
        self.input
            .consume(usize::try_from(consumed).unwrap_or(usize::MAX));
        let written = usize::try_from(made).unwrap_or(usize::MAX);
        let decoding = match outcome {
            Inflated::Progressed => Decoding::Going,
            Inflated::Ended | Inflated::Stalled => Decoding::Ended,
            Inflated::Corrupt => Decoding::Failed,
            Inflated::WorkSpent => return Err(InputError::WorkSpent),
        };
        Ok(Filled { written, decoding })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::Write;

    use debar_matching::WorkMeter;

    use super::*;
    use crate::byte_store::ProducedInMemory;

    const ROOM: u64 = 1000;
    const DECODED_BYTES: usize = 100_000;
    const MOST_CALLS: usize = 4;
    const SMALL_ROOM: usize = 4096;
    const HELD_WHEN_INPUT_RUNS_OUT: usize = 5000;

    #[test]
    fn a_deflate_member_hands_out_everything_it_decoded_after_its_input_runs_out() {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&vec![b'a'; HELD_WHEN_INPUT_RUNS_OUT])
            .unwrap();
        let compressed = Object::held(encoder.finish().unwrap(), WorkMeter::unlimited());
        let mut deflate = Deflate::new(compressed);
        let mut room = [0u8; SMALL_ROOM];
        let mut decoded = 0usize;

        loop {
            let filled = deflate.fill(&mut room).unwrap();
            decoded += filled.written;
            if filled.decoding != Decoding::Going {
                assert_eq!(filled.decoding, Decoding::Ended);
                break;
            }
        }

        assert_eq!(decoded, HELD_WHEN_INPUT_RUNS_OUT);
    }

    #[test]
    fn a_deflate_member_given_no_room_to_decode_into_stops_going_on() {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![b'a'; DECODED_BYTES]).unwrap();
        let compressed = Object::held(encoder.finish().unwrap(), WorkMeter::unlimited());
        let mut deflate = Deflate::new(compressed);

        let calls_going = (0..MOST_CALLS)
            .map(|_| deflate.fill(&mut []).unwrap())
            .take_while(|filled| filled.decoding == Decoding::Going)
            .count();

        assert!(
            calls_going < MOST_CALLS,
            "{calls_going} calls went on with no room"
        );
    }

    #[test]
    fn a_member_past_the_room_is_measured_whole_and_written_only_up_to_it() {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![b'a'; DECODED_BYTES]).unwrap();
        let compressed = Object::held(encoder.finish().unwrap(), WorkMeter::unlimited());
        let mut production = ProducedInMemory::default();

        let (decoded, extent) =
            decode(Method::Deflate, &compressed, None, &mut production, ROOM).unwrap();

        assert!(
            matches!(decoded, Decoded::Kept { length } if length == u64::try_from(DECODED_BYTES).unwrap())
        );
        assert_eq!(extent, Extent::Whole);
        assert_eq!(production.length(), ROOM);
    }
}
