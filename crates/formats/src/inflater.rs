use debar_matching::{SetupWork, WorkMeter};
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

    pub fn inflate(&mut self, input: &[u8], output: &mut [u8]) -> Inflated {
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
        room: usize,
        mut step: impl FnMut(&[u8], &mut [u8]) -> (usize, usize, Last),
    ) -> (Vec<u8>, Last) {
        let mut output = Vec::new();
        let mut at = 0usize;
        let mut out = vec![0u8; room];
        loop {
            let end = (at + piece).min(stream.len());
            let (consumed, made, last) = step(&stream[at..end], &mut out);
            at += consumed;
            output.extend_from_slice(&out[..made]);
            let stuck = consumed == 0 && made == 0;
            if last != Last::Progressed && (last != Last::Stalled || stuck)
                || stuck && at >= stream.len()
            {
                return (output, last);
            }
        }
    }

    fn by_the_crate(stream: &[u8], zlib: bool, piece: usize, room: usize) -> (Vec<u8>, Last) {
        let mut decompress = Decompress::new(zlib);
        driven(stream, piece, room, |input, output| {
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

    fn by_the_inflater(stream: &[u8], zlib: bool, piece: usize, room: usize) -> (Vec<u8>, Last) {
        let format = if zlib {
            InflatedFormat::Zlib
        } else {
            InflatedFormat::Raw
        };
        let mut inflater = Inflater::new(format, WorkMeter::unlimited());
        driven(stream, piece, room, |input, output| {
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

    fn compressed(sequence: &mut Sequence, zlib: bool) -> Vec<u8> {
        let length = sequence.below(200_000);
        let alphabet = 1 + sequence.below(255);
        let body: Vec<u8> = (0..length)
            .map(|_| u8::try_from(sequence.below(alphabet)).unwrap())
            .collect();
        let level = Compression::new(u32::try_from(sequence.below(10)).unwrap());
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

    #[test]
    fn the_inflater_gives_what_the_crate_gives_on_whole_cut_and_corrupted_streams() {
        let mut sequence = Sequence(0x5eed);
        for case in 0..120 {
            let zlib = case % 2 == 0;
            let mut stream = compressed(&mut sequence, zlib);
            match case % 3 {
                1 => stream.truncate(sequence.below(stream.len())),
                2 if !stream.is_empty() => {
                    let at = sequence.below(stream.len());
                    stream[at] ^= 1 << sequence.below(8);
                }
                _ => {}
            }
            let piece = 1 + sequence.below(40_000);
            let room = 1 + sequence.below(70_000);

            let ours = by_the_inflater(&stream, zlib, piece, room);
            let theirs = by_the_crate(&stream, zlib, piece, room);

            assert!(
                ours == theirs,
                "case {case}: {} and {:?} from the inflater, {} and {:?} from the crate",
                ours.0.len(),
                ours.1,
                theirs.0.len(),
                theirs.1
            );
        }
    }
}
