use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodingEnd, Named};
use crate::byte_store::Production;
use crate::context::ModuleContext;
use crate::decoded_window::DecodedWindow;
use crate::inflater::{Inflated, InflatedFormat, Inflater};
use crate::limits::{Extent, Limit};
use crate::module::ModuleError;
use crate::object::Object;

const COMPRESSED_READ_BYTES: usize = 16 * 1024;
const DECODED_WINDOW_BYTES: usize = 64 * 1024;

const OUTPUT_BUFFER_BYTES: u64 = 8192;
const STOPS_WITH_THE_REFERENCE_AT_MULTIPLES_OF: u64 = 4 * OUTPUT_BUFFER_BYTES;

pub struct InflatedStream {
    pub inflation: Inflation,
    pub extent: Extent,
    pub read: u64,
}

pub enum Inflation {
    Failed,
    InPart,
    WithoutItsEnd,
    Whole,
}

impl Inflation {
    pub const fn end(&self) -> DecodingEnd {
        match self {
            Self::Whole => DecodingEnd::WhereTheFormatEndsIt,
            Self::Failed | Self::InPart | Self::WithoutItsEnd => DecodingEnd::BeforeIt,
        }
    }

    pub fn left_something_or_named_its_damage(
        &self,
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<(), Named> {
        match self {
            Self::Whole => Ok(()),
            Self::InPart | Self::WithoutItsEnd => {
                context.reached_silently_where_found(found_by, Limit::DamagedStructure);
                Ok(())
            }
            Self::Failed => Err(context.left_out_where_found(found_by, Limit::DamagedStructure)),
        }
    }
}

pub fn inflate(
    compressed: &Object<'_>,
    largest_file: Option<u64>,
    production: &mut dyn Production,
) -> Result<InflatedStream, ModuleError> {
    let whole_buffers_allowed = largest_file.map(|largest| {
        largest
            .checked_div(OUTPUT_BUFFER_BYTES)
            .unwrap_or(0)
            .saturating_mul(OUTPUT_BUFFER_BYTES)
    });
    let decoded_at_most = whole_buffers_allowed.map_or(u64::MAX, |allowed| {
        allowed.saturating_add(OUTPUT_BUFFER_BYTES)
    });
    let kept_as_inflated = whole_buffers_allowed.unwrap_or(u64::MAX);
    let mut stream = Stream::new(compressed.clone(), decoded_at_most);
    let mut past_what_is_kept_as_inflated = Vec::new();
    let mut window = DecodedWindow::growing_to(DECODED_WINDOW_BYTES);
    loop {
        let before = stream.produced;
        let produced = stream.next_bytes(window.room())?;
        let fresh = window.filled(produced);
        if fresh.is_empty() {
            break;
        }
        let kept_now = usize::try_from(kept_as_inflated.saturating_sub(before))
            .unwrap_or(usize::MAX)
            .min(fresh.len());
        let (now, later) = fresh.split_at(kept_now);
        production.write(now)?;
        past_what_is_kept_as_inflated.extend_from_slice(later);
        window.grow_if_filled(produced);
    }
    if stream.failed && stream.produced == 0 {
        return Ok(InflatedStream {
            inflation: Inflation::Failed,
            extent: Extent::Whole,
            read: stream.decoder.total_in(),
        });
    }
    let extent = match largest_file {
        Some(largest) if stream.produced > largest => Extent::Cut {
            dropped_bytes_end_at: stream.produced,
        },
        _ => {
            production.write(&past_what_is_kept_as_inflated)?;
            Extent::Whole
        }
    };
    let inflation = if stream.failed || stream.cut_short {
        Inflation::InPart
    } else {
        Inflation::Whole
    };
    Ok(InflatedStream {
        inflation,
        extent,
        read: stream.decoder.total_in(),
    })
}

struct Stream<'o> {
    compressed: Object<'o>,
    decoder: Inflater,
    input: Vec<u8>,
    input_used: usize,
    input_read: u64,
    produced: u64,
    most_produced: u64,
    ended: bool,
    cut_short: bool,
    failed: bool,
}

impl<'o> Stream<'o> {
    fn new(compressed: Object<'o>, most_produced: u64) -> Self {
        Self {
            decoder: Inflater::new(InflatedFormat::Zlib, compressed.work()),
            compressed,
            input: Vec::new(),
            input_used: 0,
            input_read: 0,
            produced: 0,
            most_produced,
            ended: false,
            cut_short: false,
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
        while !self.ended && written < into.len() {
            if self.input_used >= self.input.len()
                && !self.refill()?
                && self.is_where_the_reference_stops()
            {
                self.stop_with_the_reference()?;
                break;
            }
            let (Some(input), Some(output)) =
                (self.input.get(self.input_used..), into.get_mut(written..))
            else {
                self.ended = true;
                break;
            };
            let in_before = self.decoder.total_in();
            let out_before = self.decoder.total_out();
            let outcome = self.decoder.inflate(input, output);
            let consumed = self.decoder.total_in().saturating_sub(in_before);
            let made = self.decoder.total_out().saturating_sub(out_before);
            self.input_used = self
                .input_used
                .saturating_add(usize::try_from(consumed).unwrap_or(usize::MAX));
            written = written.saturating_add(usize::try_from(made).unwrap_or(usize::MAX));
            self.compressed
                .charge_decoded(usize::try_from(made).unwrap_or(usize::MAX))?;
            match outcome {
                Inflated::Progressed => {}
                Inflated::Ended => self.ended = true,
                Inflated::Stalled => self.ran_out(),
                Inflated::WorkSpent => return Err(InputError::WorkSpent),
                Inflated::Corrupt => {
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

    fn ran_out(&mut self) {
        self.ended = true;
        self.cut_short = !self.decoder.ran_out_with_its_data_whole();
    }

    fn is_where_the_reference_stops(&self) -> bool {
        self.decoder
            .total_out()
            .is_multiple_of(STOPS_WITH_THE_REFERENCE_AT_MULTIPLES_OF)
    }

    fn stop_with_the_reference(&mut self) -> Result<(), InputError> {
        let before = self.decoder.total_out();
        let outcome = self.decoder.inflate(&[], &mut [0]);
        self.ran_out();
        self.cut_short |= self.decoder.total_out() > before;
        match outcome {
            Inflated::WorkSpent => Err(InputError::WorkSpent),
            Inflated::Progressed | Inflated::Ended | Inflated::Stalled | Inflated::Corrupt => {
                Ok(())
            }
        }
    }

    fn refill(&mut self) -> Result<bool, InputError> {
        let left = self.compressed.length().saturating_sub(self.input_read);
        let take = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(COMPRESSED_READ_BYTES);
        self.input.resize(take, 0);
        self.compressed.read_at(self.input_read, &mut self.input)?;
        self.input_read = self
            .input_read
            .saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
        self.input_used = 0;
        Ok(take > 0)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::Write;

    use debar_matching::WorkMeter;

    use super::*;
    use crate::byte_store::ProducedInMemory;

    const MOST_CALLS: usize = 4;
    const DECODED_BYTES: usize = 100_000;
    const SMALL_ROOM: usize = 4096;
    const HELD_WHEN_INPUT_RUNS_OUT: usize = 5000;
    const BLOCK_OF_NO_KIND: u8 = 0b111;

    #[test]
    fn a_stream_hands_out_everything_it_inflated_after_its_input_runs_out() {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&vec![b'a'; HELD_WHEN_INPUT_RUNS_OUT])
            .unwrap();
        let compressed = Object::held(encoder.finish().unwrap(), WorkMeter::unlimited());
        let mut stream = Stream::new(compressed, u64::MAX);
        let mut room = [0u8; SMALL_ROOM];

        while stream.next_bytes(&mut room).unwrap() > 0 {}

        assert_eq!(
            stream.produced,
            u64::try_from(HELD_WHEN_INPUT_RUNS_OUT).unwrap()
        );
        assert!(!stream.failed);
    }

    #[test]
    fn a_stream_hands_out_everything_it_inflated_before_the_damage() {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&vec![b'a'; HELD_WHEN_INPUT_RUNS_OUT])
            .unwrap();
        encoder.flush().unwrap();
        let damaged = [&encoder.get_ref()[..], &[BLOCK_OF_NO_KIND]].concat();
        let compressed = Object::held(damaged, WorkMeter::unlimited());
        let mut stream = Stream::new(compressed, u64::MAX);
        let mut room = [0u8; SMALL_ROOM];

        while stream.next_bytes(&mut room).unwrap() > 0 {}

        assert_eq!(
            stream.produced,
            u64::try_from(HELD_WHEN_INPUT_RUNS_OUT).unwrap()
        );
        assert!(stream.failed);
    }

    #[test]
    fn a_stream_is_whole_unless_some_of_its_data_is_missing_or_refused() {
        const CHECKSUM_BYTES: usize = 4;
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"what the stream holds").unwrap();
        encoder.flush().unwrap();
        let flushed = encoder.get_ref().clone();
        let finished = encoder.finish().unwrap();
        let mut wrong_checksum = finished.clone();
        *wrong_checksum.last_mut().unwrap() ^= 1;
        for (stream, whole, case) in [
            (&finished[..], true, "finished"),
            (&wrong_checksum, false, "failing its checksum"),
            (
                &finished[..finished.len() - CHECKSUM_BYTES],
                true,
                "lacking its checksum",
            ),
            (&flushed, true, "flushed, with no last block"),
            (&flushed[..flushed.len() / 2], false, "cut inside its data"),
            (
                &[&flushed[..], &[BLOCK_OF_NO_KIND]].concat(),
                false,
                "refused after its data",
            ),
        ] {
            let compressed = Object::held(stream.to_vec(), WorkMeter::unlimited());
            let InflatedStream { inflation, .. } =
                inflate(&compressed, None, &mut ProducedInMemory::default()).unwrap();
            assert_eq!(matches!(inflation, Inflation::Whole), whole, "{case}");
        }
    }

    #[test]
    fn a_stream_lacking_its_checksum_stops_where_the_reference_does_and_is_told_cut_there() {
        const CHECKSUM_BYTES: usize = 4;
        const STOP: usize = 32 * 1024;
        for (length, made, whole) in [
            (STOP - 1, STOP - 1, true),
            (STOP, STOP, true),
            (STOP + 1, STOP, false),
            (STOP + 100, STOP + 100, true),
            (STOP + 258, STOP, false),
            (3 * STOP + 18, 3 * STOP + 18, true),
        ] {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(&vec![b'a'; length]).unwrap();
            let mut stream = encoder.finish().unwrap();
            stream.truncate(stream.len() - CHECKSUM_BYTES);
            let compressed = Object::held(stream, WorkMeter::unlimited());
            let mut production = ProducedInMemory::default();
            let InflatedStream { inflation, .. } =
                inflate(&compressed, None, &mut production).unwrap();
            let inflated = Box::new(production).finished();
            assert_eq!(inflated.length(), u64::try_from(made).unwrap(), "{length}");
            assert_eq!(matches!(inflation, Inflation::Whole), whole, "{length}");
        }
    }

    #[test]
    fn a_stream_given_no_room_to_inflate_into_ends_its_calls() {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![b'a'; DECODED_BYTES]).unwrap();
        let compressed = Object::held(encoder.finish().unwrap(), WorkMeter::unlimited());
        let mut stream = Stream::new(compressed, u64::MAX);

        let made: Vec<usize> = (0..MOST_CALLS)
            .map(|_| stream.next_bytes(&mut []).unwrap())
            .collect();

        assert_eq!(made, vec![0; MOST_CALLS]);
        assert_eq!(stream.produced, 0);
    }
}
