use debar_matching::{DecodingWork, SetupWork, WorkMeter};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{
    DecompressorOxide, TINFL_LZ_DICT_SIZE, decompress, inflate_flags,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InflatedFormat {
    Zlib,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inflated {
    Progressed,
    Stalled,
    Ended,
    Corrupt,
    WorkSpent,
}

pub struct Inflater {
    decompressor: Box<DecompressorOxide>,
    window: Box<[u8]>,
    window_at: usize,
    window_held: usize,
    format: InflatedFormat,
    last_status: TINFLStatus,
    first_block_charged: bool,
    refused: bool,
    total_in: u64,
    total_out: u64,
    work: WorkMeter,
}

impl Inflater {
    #[must_use]
    pub fn new(format: InflatedFormat, work: WorkMeter) -> Self {
        Self {
            decompressor: Box::default(),
            window: vec![0u8; TINFL_LZ_DICT_SIZE].into_boxed_slice(),
            window_at: 0,
            window_held: 0,
            format,
            last_status: TINFLStatus::NeedsMoreInput,
            first_block_charged: false,
            refused: false,
            total_in: 0,
            total_out: 0,
            work,
        }
    }

    pub fn reset(&mut self, format: InflatedFormat) {
        self.decompressor.init();
        self.window.fill(0);
        self.window_at = 0;
        self.window_held = 0;
        self.format = format;
        self.last_status = TINFLStatus::NeedsMoreInput;
        self.first_block_charged = false;
        self.refused = false;
        self.total_in = 0;
        self.total_out = 0;
    }

    #[must_use]
    pub const fn total_in(&self) -> u64 {
        self.total_in
    }

    #[must_use]
    pub const fn total_out(&self) -> u64 {
        self.total_out
    }

    #[must_use]
    pub const fn holds_output(&self) -> bool {
        self.window_held != 0
    }

    pub fn hand_out_what_came_before_the_damage(&mut self, output: &mut [u8]) -> usize {
        self.hand_out_held(output)
    }

    pub fn inflate(&mut self, input: &[u8], output: &mut [u8]) -> Inflated {
        let (in_before, out_before) = (self.total_in, self.total_out);
        let outcome = self.inflated_whatever_it_moved(input, output);
        let moved = self.total_in != in_before || self.total_out != out_before;
        match outcome {
            Inflated::Progressed | Inflated::Stalled if moved => Inflated::Progressed,
            Inflated::Progressed | Inflated::Stalled => Inflated::Stalled,
            Inflated::Ended | Inflated::Corrupt | Inflated::WorkSpent => outcome,
        }
    }

    fn inflated_whatever_it_moved(&mut self, input: &[u8], output: &mut [u8]) -> Inflated {
        if self.refused {
            return Inflated::WorkSpent;
        }
        if self.last_status == TINFLStatus::FailedCannotMakeProgress {
            return Inflated::Stalled;
        }
        if failed(self.last_status) {
            return Inflated::Corrupt;
        }
        if self.window_held != 0 {
            self.hand_out_held(output);
            return self.after_handing_out();
        }
        if !self.first_block_charged {
            self.first_block_charged = true;
            if self.block_refused() {
                return Inflated::WorkSpent;
            }
        }
        let mut consumed = 0usize;
        let mut written = 0usize;
        loop {
            let rest = input.get(consumed..).unwrap_or_default();
            let Some((status, taken)) = self.decompressed_across_blocks(rest) else {
                return Inflated::WorkSpent;
            };
            self.last_status = status;
            consumed = consumed.saturating_add(taken).min(input.len());
            let out = output.get_mut(written..).unwrap_or_default();
            written = written.saturating_add(self.hand_out_held(out));
            if status == TINFLStatus::FailedCannotMakeProgress {
                return Inflated::Stalled;
            }
            if failed(status) {
                return Inflated::Corrupt;
            }
            if status == TINFLStatus::NeedsMoreInput && input.is_empty() {
                return Inflated::Stalled;
            }
            let input_or_output_used_up = consumed >= input.len() || written >= output.len();
            if status == TINFLStatus::Done || input_or_output_used_up || self.window_held != 0 {
                return self.after_handing_out();
            }
        }
    }

    fn decompressed_across_blocks(&mut self, input: &[u8]) -> Option<(TINFLStatus, usize)> {
        let flags = self.flags();
        let mut taken = 0usize;
        loop {
            let (status, taken_now, made) = decompress(
                &mut self.decompressor,
                input.get(taken..).unwrap_or_default(),
                &mut self.window,
                self.window_at.saturating_add(self.window_held),
                flags,
            );
            taken = taken.saturating_add(taken_now);
            self.total_in = self.total_in.saturating_add(as_count(taken_now));
            self.window_held = self.window_held.saturating_add(made);
            let inflated = DecodingWork::Inflated {
                from_bytes: as_count(taken_now),
                bytes: as_count(made),
            };
            self.refused = self
                .work
                .charge_decoding_within_the_budget(inflated)
                .is_err();
            if self.refused {
                return None;
            }
            if status != TINFLStatus::BlockBoundary {
                return Some((status, taken));
            }
            if self.block_refused() {
                return None;
            }
        }
    }

    fn block_refused(&mut self) -> bool {
        self.refused = self
            .work
            .charge_setup_within_the_budget(SetupWork::InflatedBlock)
            .is_err();
        self.refused
    }

    fn flags(&self) -> u32 {
        let format = match self.format {
            InflatedFormat::Zlib => {
                inflate_flags::TINFL_FLAG_COMPUTE_ADLER32
                    | inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
            }
            InflatedFormat::Raw => inflate_flags::TINFL_FLAG_IGNORE_ADLER32,
        };
        format
            | inflate_flags::TINFL_FLAG_HAS_MORE_INPUT
            | inflate_flags::TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY
    }

    fn after_handing_out(&self) -> Inflated {
        if self.last_status == TINFLStatus::Done && self.window_held == 0 {
            Inflated::Ended
        } else {
            Inflated::Progressed
        }
    }

    fn hand_out_held(&mut self, output: &mut [u8]) -> usize {
        let wanted = self.window_held.min(output.len());
        let end = self.window_at.saturating_add(wanted);
        let handed = match (
            output.get_mut(..wanted),
            self.window.get(self.window_at..end),
        ) {
            (Some(into), Some(from)) => {
                into.copy_from_slice(from);
                wanted
            }
            (None, _) | (_, None) => 0,
        };
        self.window_held = self.window_held.saturating_sub(handed);
        self.window_at = end & (TINFL_LZ_DICT_SIZE - 1);
        self.total_out = self.total_out.saturating_add(as_count(handed));
        handed
    }
}

const fn failed(status: TINFLStatus) -> bool {
    !matches!(
        status,
        TINFLStatus::Done
            | TINFLStatus::NeedsMoreInput
            | TINFLStatus::HasMoreOutput
            | TINFLStatus::BlockBoundary
    )
}

fn as_count(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing
    )]

    use std::io::Write as _;

    use debar_matching::WorkMeter;
    use flate2::write::{DeflateEncoder, ZlibEncoder};
    use flate2::{Compression, Decompress, FlushDecompress, Status};

    use super::{Inflated, InflatedFormat, Inflater};

    const WINDOW_BYTES: usize = 32 * 1024;

    #[derive(Debug, PartialEq, Eq)]
    enum Last {
        Progressed,
        Stalled,
        Ended,
        Corrupt,
    }

    struct Sequence(u64);

    impl Sequence {
        fn below(&mut self, bound: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(self.0 >> 33).unwrap() % bound.max(1)
        }
    }

    fn driven(
        stream: &[u8],
        piece: usize,
        rooms: &[usize],
        mut step: impl FnMut(&[u8], &mut [u8]) -> (usize, usize, Last),
    ) -> (Vec<u8>, Last) {
        let mut output = Vec::new();
        let mut at = 0usize;
        let mut out = vec![0u8; rooms.iter().copied().max().unwrap_or(0)];
        let mut call = 0usize;
        loop {
            let room = rooms[call % rooms.len()];
            call += 1;
            let end = (at + piece).min(stream.len());
            let (consumed, made, last) = step(&stream[at..end], &mut out[..room]);
            at += consumed;
            output.extend_from_slice(&out[..made]);
            if room == 0 && !matches!(last, Last::Ended | Last::Corrupt) {
                continue;
            }
            let stuck = consumed == 0 && made == 0;
            if last != Last::Progressed && (last != Last::Stalled || stuck)
                || stuck && at >= stream.len()
            {
                return (output, last);
            }
        }
    }

    fn by_the_crate(
        decompress: &mut Decompress,
        stream: &[u8],
        piece: usize,
        rooms: &[usize],
    ) -> (Vec<u8>, Last) {
        driven(stream, piece, rooms, |input, output| {
            let (in_before, out_before) = (decompress.total_in(), decompress.total_out());
            let status = decompress.decompress(input, output, FlushDecompress::None);
            let consumed = usize::try_from(decompress.total_in() - in_before).unwrap();
            let made = usize::try_from(decompress.total_out() - out_before).unwrap();
            let last = match status {
                Ok(Status::Ok) => Last::Progressed,
                Ok(Status::BufError) => Last::Stalled,
                Ok(Status::StreamEnd) => Last::Ended,
                Err(_) => Last::Corrupt,
            };
            (consumed, made, last)
        })
    }

    fn by_the_inflater(
        inflater: &mut Inflater,
        stream: &[u8],
        piece: usize,
        rooms: &[usize],
    ) -> (Vec<u8>, Last) {
        driven(stream, piece, rooms, |input, output| {
            let (in_before, out_before) = (inflater.total_in(), inflater.total_out());
            let outcome = inflater.inflate(input, output);
            let consumed = usize::try_from(inflater.total_in() - in_before).unwrap();
            let made = usize::try_from(inflater.total_out() - out_before).unwrap();
            let last = match outcome {
                Inflated::Progressed => Last::Progressed,
                Inflated::Stalled => Last::Stalled,
                Inflated::Ended => Last::Ended,
                Inflated::Corrupt | Inflated::WorkSpent => Last::Corrupt,
            };
            (consumed, made, last)
        })
    }

    const fn format_of(zlib: bool) -> InflatedFormat {
        if zlib {
            InflatedFormat::Zlib
        } else {
            InflatedFormat::Raw
        }
    }

    struct Compared {
        ours: (Vec<u8>, Last),
        theirs: (Vec<u8>, Last),
    }

    impl Compared {
        fn fresh(stream: &[u8], zlib: bool, piece: usize, rooms: &[usize]) -> Self {
            let mut inflater = Inflater::new(format_of(zlib), WorkMeter::unlimited());
            let mut decompress = Decompress::new(zlib);
            Self {
                ours: by_the_inflater(&mut inflater, stream, piece, rooms),
                theirs: by_the_crate(&mut decompress, stream, piece, rooms),
            }
        }

        fn assert_same(&self, case: usize) {
            assert!(
                self.ours == self.theirs,
                "case {case}: {} and {:?} from the inflater, {} and {:?} from the crate",
                self.ours.0.len(),
                self.ours.1,
                self.theirs.0.len(),
                self.theirs.1
            );
        }
    }

    fn deflated(blocks: &[Vec<u8>], level: Compression, zlib: bool) -> Vec<u8> {
        if zlib {
            let mut encoder = ZlibEncoder::new(Vec::new(), level);
            for block in blocks {
                encoder.write_all(block).unwrap();
                encoder.flush().unwrap();
            }
            encoder.finish().unwrap()
        } else {
            let mut encoder = DeflateEncoder::new(Vec::new(), level);
            for block in blocks {
                encoder.write_all(block).unwrap();
                encoder.flush().unwrap();
            }
            encoder.finish().unwrap()
        }
    }

    fn body(sequence: &mut Sequence, length: usize, alphabet: usize) -> Vec<u8> {
        (0..length)
            .map(|_| u8::try_from(sequence.below(alphabet)).unwrap())
            .collect()
    }

    fn level(sequence: &mut Sequence) -> Compression {
        Compression::new(u32::try_from(sequence.below(10)).unwrap())
    }

    fn compressed(sequence: &mut Sequence, zlib: bool) -> Vec<u8> {
        let length = sequence.below(200_000);
        let alphabet = 1 + sequence.below(255);
        let body = body(sequence, length, alphabet);
        let level = level(sequence);
        if zlib {
            let mut encoder = ZlibEncoder::new(Vec::new(), level);
            encoder.write_all(&body).unwrap();
            encoder.finish().unwrap()
        } else {
            let mut encoder = DeflateEncoder::new(Vec::new(), level);
            encoder.write_all(&body).unwrap();
            encoder.finish().unwrap()
        }
    }

    fn whole_cut_or_corrupted(
        sequence: &mut Sequence,
        mut stream: Vec<u8>,
        case: usize,
    ) -> Vec<u8> {
        match case % 3 {
            1 => stream.truncate(sequence.below(stream.len())),
            2 if !stream.is_empty() => {
                let at = sequence.below(stream.len());
                stream[at] ^= 1 << sequence.below(8);
            }
            _ => {}
        }
        stream
    }

    #[test]
    fn the_inflater_gives_what_the_crate_gives_on_whole_cut_and_corrupted_streams() {
        let mut sequence = Sequence(0x5eed);
        for case in 0..120 {
            let zlib = case % 2 == 0;
            let stream = compressed(&mut sequence, zlib);
            let stream = whole_cut_or_corrupted(&mut sequence, stream, case);
            let piece = 1 + sequence.below(40_000);
            let room = 1 + sequence.below(70_000);

            Compared::fresh(&stream, zlib, piece, &[room]).assert_same(case);
        }
    }

    #[test]
    fn the_inflater_gives_what_the_crate_gives_when_calls_come_with_no_output_room() {
        let mut sequence = Sequence(0x0e57);
        for case in 0..60 {
            let zlib = case % 2 == 0;
            let stream = compressed(&mut sequence, zlib);
            let stream = whole_cut_or_corrupted(&mut sequence, stream, case);
            let piece = 1 + sequence.below(40_000);
            let room = 1 + sequence.below(70_000);

            Compared::fresh(&stream, zlib, piece, &[0, room, 0, 0, room]).assert_same(case);
        }
    }

    #[test]
    fn a_call_that_neither_consumes_nor_makes_anything_reports_no_progress() {
        let mut sequence = Sequence(0x9a55);
        for case in 0..20 {
            let zlib = case % 2 == 0;
            let stream = compressed(&mut sequence, zlib);
            let mut inflater = Inflater::new(format_of(zlib), WorkMeter::unlimited());
            for _ in 0..4 {
                let (in_before, out_before) = (inflater.total_in(), inflater.total_out());
                let outcome = inflater.inflate(&stream, &mut []);
                let progressed =
                    inflater.total_in() != in_before || inflater.total_out() != out_before;

                assert_eq!(
                    outcome == Inflated::Progressed,
                    progressed,
                    "case {case}: {outcome:?} after a call that progressed: {progressed}"
                );
            }
        }
    }

    #[test]
    fn a_call_with_input_and_output_room_reports_progress_exactly_when_it_made_some() {
        let mut sequence = Sequence(0x51de);
        for case in 0..40 {
            let zlib = case % 2 == 0;
            let stream = compressed(&mut sequence, zlib);
            let stream = whole_cut_or_corrupted(&mut sequence, stream, case);
            let mut inflater = Inflater::new(format_of(zlib), WorkMeter::unlimited());
            let mut out = vec![0u8; 1 + sequence.below(70_000)];
            let piece = 1 + sequence.below(40_000);
            let mut at = 0usize;
            loop {
                let end = (at + piece).min(stream.len());
                let (in_before, out_before) = (inflater.total_in(), inflater.total_out());
                let outcome = inflater.inflate(&stream[at..end], &mut out);
                let consumed = usize::try_from(inflater.total_in() - in_before).unwrap();
                let progressed = consumed > 0 || inflater.total_out() != out_before;
                at += consumed;
                match outcome {
                    Inflated::Progressed => assert!(progressed, "case {case}"),
                    Inflated::Stalled => {
                        assert!(!progressed, "case {case}");
                        break;
                    }
                    Inflated::Ended | Inflated::Corrupt | Inflated::WorkSpent => break,
                }
            }
        }
    }

    #[test]
    fn the_inflater_gives_what_the_crate_gives_when_reset_between_streams() {
        let mut sequence = Sequence(0x4e5e);
        let mut inflater = Inflater::new(InflatedFormat::Raw, WorkMeter::unlimited());
        let mut decompress = Decompress::new(false);
        for case in 0..60 {
            let zlib = sequence.below(2) == 0;
            let stream = compressed(&mut sequence, zlib);
            let stream = whole_cut_or_corrupted(&mut sequence, stream, case);
            let piece = 1 + sequence.below(40_000);
            let rooms = [1 + sequence.below(70_000)];
            inflater.reset(format_of(zlib));
            decompress.reset(zlib);

            Compared {
                ours: by_the_inflater(&mut inflater, &stream, piece, &rooms),
                theirs: by_the_crate(&mut decompress, &stream, piece, &rooms),
            }
            .assert_same(case);
        }
    }

    #[test]
    fn the_inflater_gives_what_the_crate_gives_when_a_block_ends_at_the_window_edge() {
        let mut sequence = Sequence(0xed6e);
        for case in 0..40 {
            let zlib = case % 2 == 0;
            let alphabet = 1 + sequence.below(255);
            let blocks = [
                body(&mut sequence, WINDOW_BYTES, alphabet),
                body(&mut sequence, WINDOW_BYTES, alphabet),
                body(&mut sequence, 1 + case * 997, alphabet),
            ];
            let level = level(&mut sequence);
            let stream = deflated(&blocks, level, zlib);
            let piece = 1 + sequence.below(40_000);
            let rooms = match case % 4 {
                0 => vec![WINDOW_BYTES],
                1 => vec![WINDOW_BYTES - 1, 1],
                2 => vec![0, WINDOW_BYTES + 1],
                _ => vec![1 + sequence.below(70_000)],
            };

            Compared::fresh(&stream, zlib, piece, &rooms).assert_same(case);
        }
    }
}
