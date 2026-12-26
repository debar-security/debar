mod end_of_block_check;
mod since_the_last_block;

use debar_matching::{DecodingWork, SetupWork, WorkMeter};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{
    DecompressorOxide, TINFL_LZ_DICT_SIZE, decompress, inflate_flags,
};

use crate::inflater::end_of_block_check::{BlockHeader, EndOfBlockCheck};
use crate::inflater::since_the_last_block::SinceTheLastBlock;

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
    window_written_to: usize,
    format: InflatedFormat,
    last_status: TINFLStatus,
    first_block_charged: bool,
    header_check: Option<EndOfBlockCheck>,
    since_the_last_block: Option<SinceTheLastBlock>,
    refused: bool,
    total_in: u64,
    total_out: u64,
    work: WorkMeter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataWhenItRanOut {
    Cut,
    WholeAfterABlock,
    WholeButForItsChecksum,
}

impl Inflater {
    #[must_use]
    pub fn new(format: InflatedFormat, work: WorkMeter) -> Self {
        Self {
            decompressor: Box::default(),
            window: vec![0u8; TINFL_LZ_DICT_SIZE].into_boxed_slice(),
            window_at: 0,
            window_held: 0,
            window_written_to: 0,
            format,
            last_status: TINFLStatus::NeedsMoreInput,
            first_block_charged: false,
            header_check: Some(header_check_of_the_first_block(format)),
            since_the_last_block: None,
            refused: false,
            total_in: 0,
            total_out: 0,
            work,
        }
    }

    pub fn begin_another(&mut self, format: InflatedFormat, work: WorkMeter) {
        self.work = work;
        self.reset(format);
    }

    pub fn reset(&mut self, format: InflatedFormat) {
        self.decompressor.init();
        if let Some(written) = self.window.get_mut(..self.window_written_to) {
            written.fill(0);
        }
        self.window_written_to = 0;
        self.window_at = 0;
        self.window_held = 0;
        self.format = format;
        self.last_status = TINFLStatus::NeedsMoreInput;
        self.first_block_charged = false;
        self.header_check = Some(header_check_of_the_first_block(format));
        self.since_the_last_block = None;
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
    pub fn made_everything_before_failing(&self) -> bool {
        self.last_status == TINFLStatus::Adler32Mismatch
    }

    #[must_use]
    pub const fn holds_output(&self) -> bool {
        self.window_held != 0
    }

    #[must_use]
    pub fn ran_out_with_its_data_whole(&mut self) -> bool {
        self.data_when_it_ran_out() != DataWhenItRanOut::Cut
    }

    #[must_use]
    pub fn data_when_it_ran_out(&mut self) -> DataWhenItRanOut {
        if self.last_status == TINFLStatus::HasMoreOutput && self.window_held == 0 {
            let _ = self.inflate(&[], &mut []);
            if self.window_held != 0 {
                return DataWhenItRanOut::Cut;
            }
        }
        if self.last_status != TINFLStatus::NeedsMoreInput {
            DataWhenItRanOut::Cut
        } else if self.format == InflatedFormat::Zlib && self.lacks_only_its_checksum() {
            DataWhenItRanOut::WholeButForItsChecksum
        } else if self
            .since_the_last_block
            .is_some_and(SinceTheLastBlock::holds_no_data)
        {
            DataWhenItRanOut::WholeAfterABlock
        } else {
            DataWhenItRanOut::Cut
        }
    }

    fn lacks_only_its_checksum(&self) -> bool {
        const BYTES_OF_ANY_CHECKSUM: [u8; 4] = [0; 4];
        let mut given_a_checksum = self.decompressor.clone();
        let (status, _, _) = decompress(
            &mut given_a_checksum,
            &BYTES_OF_ANY_CHECKSUM,
            &mut [],
            0,
            self.flags() | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        matches!(status, TINFLStatus::Done | TINFLStatus::Adler32Mismatch)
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
        if self.window_held != 0 {
            self.hand_out_held(output);
            return self.after_handing_out();
        }
        if failed(self.last_status) {
            return Inflated::Corrupt;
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
                return self.after_handing_out();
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
        let mut taken = 0usize;
        loop {
            let unread = input.get(taken..).unwrap_or_default();
            match self.next_block_header(unread)? {
                BlockHeader::HasNoEndOfBlockCode => return Some((TINFLStatus::Failed, taken)),
                BlockHeader::WillHaveNoEndOfBlockCode => {
                    self.taken_since_the_last_block(unread);
                    return Some((TINFLStatus::NeedsMoreInput, input.len()));
                }
                BlockHeader::NeedsInput | BlockHeader::LeftToTheDecoder => {}
            }
            let flags = self.flags();
            let (status, taken_now, made) = decompress(
                &mut self.decompressor,
                unread,
                &mut self.window,
                self.window_at.saturating_add(self.window_held),
                flags,
            );
            taken = taken.saturating_add(taken_now);
            self.taken_since_the_last_block(unread.get(..taken_now).unwrap_or_default());
            self.window_held = self.window_held.saturating_add(made);
            self.window_written_to = self
                .window_written_to
                .max(self.window_at.saturating_add(self.window_held))
                .min(self.window.len());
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
            let left_over = self.decompressor.block_boundary_state();
            self.header_check = left_over.as_ref().map(|left_over| {
                EndOfBlockCheck::of_the_block_after(
                    u64::from(left_over.bit_buf),
                    u32::from(left_over.num_bits),
                )
            });
            self.since_the_last_block = left_over.map(|left_over| {
                SinceTheLastBlock::ending_with(left_over.bit_buf, left_over.num_bits)
            });
            if self.block_refused() {
                return None;
            }
        }
    }

    fn taken_since_the_last_block(&mut self, taken: &[u8]) {
        self.total_in = self.total_in.saturating_add(as_count(taken.len()));
        if let Some(since) = self.since_the_last_block.as_mut() {
            since.take(taken);
        }
    }

    fn next_block_header(&mut self, input: &[u8]) -> Option<BlockHeader> {
        let Some(check) = self.header_check.as_mut() else {
            return Some(BlockHeader::LeftToTheDecoder);
        };
        let header = check.read(input);
        let steps = check.steps_to_charge();
        if self.charge_refused(SetupWork::EndOfBlockLookedFor { steps }) {
            return None;
        }
        if header == BlockHeader::LeftToTheDecoder {
            self.header_check = None;
        }
        Some(header)
    }

    fn block_refused(&mut self) -> bool {
        self.charge_refused(SetupWork::InflatedBlock)
    }

    fn charge_refused(&mut self, work: SetupWork) -> bool {
        self.refused = self.work.charge_setup_within_the_budget(work).is_err();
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
        let made = self.total_out.saturating_add(as_count(self.window_held));
        let reaching_back_no_further_than_the_start = if made < as_count(TINFL_LZ_DICT_SIZE) {
            inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF
        } else {
            0
        };
        format
            | reaching_back_no_further_than_the_start
            | inflate_flags::TINFL_FLAG_HAS_MORE_INPUT
            | inflate_flags::TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY
    }

    fn after_handing_out(&self) -> Inflated {
        if self.window_held != 0 {
            Inflated::Progressed
        } else if self.last_status == TINFLStatus::Done {
            Inflated::Ended
        } else if failed(self.last_status) {
            Inflated::Corrupt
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

const fn header_check_of_the_first_block(format: InflatedFormat) -> EndOfBlockCheck {
    match format {
        InflatedFormat::Zlib => EndOfBlockCheck::of_a_zlib_stream(),
        InflatedFormat::Raw => EndOfBlockCheck::of_a_raw_stream(),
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
    use crate::deflate_decoder::{DeflateDecoder, DeflateStop};

    const WINDOW_BYTES: usize = 32 * 1024;

    #[derive(Debug, Clone, PartialEq, Eq)]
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

    fn by_the_strict_decoder(stream: &[u8], zlib: bool) -> (Vec<u8>, Last) {
        const ZLIB_HEADER: [u8; 2] = [0x78, 0x01];
        let mut decoder = DeflateDecoder::zlib(WorkMeter::unlimited());
        let mut output = Vec::new();
        if !zlib {
            decoder.decode(&ZLIB_HEADER, &mut output, usize::MAX);
        }
        let last = match decoder.decode(stream, &mut output, usize::MAX).stop {
            DeflateStop::StreamEnd => Last::Ended,
            DeflateStop::Corrupt | DeflateStop::NeedsADictionary => Last::Corrupt,
            DeflateStop::InputShort | DeflateStop::OutputFull | DeflateStop::WorkSpent => {
                Last::Stalled
            }
        };
        if !zlib && decoder.has_read_its_last_block() {
            return (output, Last::Ended);
        }
        (output, last)
    }

    impl Compared {
        fn damaged(stream: &[u8], zlib: bool, piece: usize, rooms: &[usize]) -> Self {
            let mut inflater = Inflater::new(format_of(zlib), WorkMeter::unlimited());
            let ours = by_the_inflater(&mut inflater, stream, piece, rooms);
            let theirs = by_the_strict_decoder(stream, zlib);
            let refused_sooner = theirs.1 == Last::Stalled && ours.1 == Last::Corrupt;
            let theirs = if refused_sooner {
                (theirs.0, Last::Corrupt)
            } else {
                theirs
            };
            Self { ours, theirs }
        }

        fn whole_cut_or_damaged(
            stream: &[u8],
            zlib: bool,
            piece: usize,
            rooms: &[usize],
            case: usize,
        ) -> Self {
            if case % 3 == 2 {
                Self::damaged(stream, zlib, piece, rooms)
            } else {
                Self::fresh(stream, zlib, piece, rooms)
            }
        }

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

            Compared::whole_cut_or_damaged(&stream, zlib, piece, &[room], case).assert_same(case);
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

            Compared::whole_cut_or_damaged(&stream, zlib, piece, &[0, room, 0, 0, room], case)
                .assert_same(case);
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

            let ours = by_the_inflater(&mut inflater, &stream, piece, &rooms);
            let theirs = by_the_crate(&mut decompress, &stream, piece, &rooms);
            if case % 3 == 2 {
                let theirs = Compared::damaged(&stream, zlib, piece, &rooms).theirs;
                Compared { ours, theirs }.assert_same(case);
            } else {
                Compared { ours, theirs }.assert_same(case);
            }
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

    #[derive(Default)]
    struct BitWriter {
        bytes: Vec<u8>,
        filled: u32,
    }

    impl BitWriter {
        fn bits(mut self, value: u32, count: u32) -> Self {
            for bit in 0..count {
                if self.filled.is_multiple_of(8) {
                    self.bytes.push(0);
                }
                *self.bytes.last_mut().unwrap() |=
                    u8::try_from(value >> bit & 1).unwrap() << (self.filled % 8);
                self.filled += 1;
            }
            self
        }

        fn code(self, code: u32, count: u32) -> Self {
            self.bits(code.reverse_bits() >> (32 - count), count)
        }

        fn fixed_literal(self, literal: u8) -> Self {
            self.code(0x30 + u32::from(literal), 8)
        }

        fn fixed_block_of(self, literals: &[u8], last: u32) -> Self {
            literals
                .iter()
                .fold(self.bits(last, 1).bits(1, 2), |block, literal| {
                    block.fixed_literal(*literal)
                })
                .code(0, 7)
        }

        fn fixed_copy_of_three(self, distance_code: u32, extra: u32, extra_bits: u32) -> Self {
            self.code(1, 7)
                .code(distance_code, 5)
                .bits(extra, extra_bits)
        }
    }

    fn inflated_raw(stream: &[u8], piece: usize, room: usize) -> (Vec<u8>, Last) {
        let mut inflater = Inflater::new(InflatedFormat::Raw, WorkMeter::unlimited());
        by_the_inflater(&mut inflater, stream, piece, &[room])
    }

    #[test]
    fn a_copy_from_before_the_start_is_refused_with_what_came_before_it_kept() {
        for literals in [0usize, 1, 2, 3] {
            for (distance, code) in [(1, 0), (2, 1), (3, 2), (4, 3)] {
                let mut stream = BitWriter::default().bits(1, 1).bits(1, 2);
                for literal in b"abcd".iter().take(literals) {
                    stream = stream.fixed_literal(*literal);
                }
                let stream = stream
                    .fixed_copy_of_three(code, 0, 0)
                    .fixed_literal(b'z')
                    .code(0, 7)
                    .bytes;
                for (piece, room) in [(1, 1), (1, 100), (100, 1), (100, 100)] {
                    let (output, last) = inflated_raw(&stream, piece, room);
                    if distance > literals {
                        assert_eq!(
                            output,
                            b"abcd"[..literals],
                            "{distance} back after {literals}"
                        );
                        assert_eq!(last, Last::Corrupt);
                    } else {
                        assert_eq!(output.len(), literals + 4);
                        assert_eq!(last, Last::Ended);
                    }
                }
            }
        }
    }

    #[test]
    fn a_copy_reaches_the_whole_window_once_that_much_is_made_and_no_further_before() {
        const FARTHEST_DISTANCE_CODE: u32 = 29;
        const EXTRA_BITS: u32 = 13;
        for (stored, refused) in [(WINDOW_BYTES - 1, true), (WINDOW_BYTES, false)] {
            let length = u16::try_from(stored).unwrap();
            let mut stream = vec![0u8];
            stream.extend_from_slice(&length.to_le_bytes());
            stream.extend_from_slice(&(!length).to_le_bytes());
            let mut sequence = Sequence(0x0ff5);
            let body = body(&mut sequence, stored, 255);
            stream.extend_from_slice(&body);
            stream.extend(
                BitWriter::default()
                    .bits(1, 1)
                    .bits(1, 2)
                    .fixed_copy_of_three(FARTHEST_DISTANCE_CODE, (1 << EXTRA_BITS) - 1, EXTRA_BITS)
                    .code(0, 7)
                    .bytes,
            );
            for (piece, room) in [(7, 4096), (100_000, 100_000), (5000, 1)] {
                let (output, last) = inflated_raw(&stream, piece, room);
                if refused {
                    assert_eq!((output.len(), last), (stored, Last::Corrupt));
                } else {
                    assert_eq!(last, Last::Ended);
                    assert_eq!(output[stored..], body[..3]);
                }
            }
        }
    }

    #[test]
    fn everything_made_before_damage_is_handed_out_however_little_room_each_call_has() {
        const RESERVED_BLOCK: u8 = 0b111;
        let mut sequence = Sequence(0xda3a);
        for made in [1usize, 20_000, WINDOW_BYTES, 60_000] {
            let body = body(&mut sequence, made, 255);
            let length = u16::try_from(made).unwrap();
            let raw = [
                &[0],
                &length.to_le_bytes()[..],
                &(!length).to_le_bytes(),
                &body,
                &[RESERVED_BLOCK],
            ]
            .concat();
            for (zlib, stream) in [
                (false, raw.clone()),
                (true, [&ZLIB_HEADER[..], &raw].concat()),
            ] {
                for room in [1000, 8192, 100_000] {
                    let mut inflater = Inflater::new(format_of(zlib), WorkMeter::unlimited());
                    let (output, last) = by_the_inflater(&mut inflater, &stream, 100_000, &[room]);
                    assert_eq!(
                        (output.len(), last),
                        (made, Last::Corrupt),
                        "room for {room}"
                    );
                    assert_eq!(output, body);
                }
            }
        }
    }

    const ZLIB_HEADER: [u8; 2] = [0x78, 0x01];
    const PIECES_AND_ROOMS: [(usize, usize); 5] = [(1, 1), (1, 100), (3, 7), (2, 100), (100, 100)];

    fn after_a_zlib_header() -> BitWriter {
        BitWriter::default()
            .bits(u32::from(ZLIB_HEADER[0]), 8)
            .bits(u32::from(ZLIB_HEADER[1]), 8)
    }

    fn with_a_dynamic_block_of_two_letters(
        before: BitWriter,
        second_code_ends_the_block: bool,
    ) -> Vec<u8> {
        let lengths_of_one_and_of_long_zeros =
            [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut block = before
            .bits(1, 1)
            .bits(2, 2)
            .bits(0, 5)
            .bits(0, 5)
            .bits(14, 4);
        for length in lengths_of_one_and_of_long_zeros {
            block = block.bits(length, 3);
        }
        let one = |block: BitWriter| block.code(0, 1);
        let zeros = |block: BitWriter, count: u32| block.code(1, 1).bits(count - 11, 7);
        let block = one(zeros(block, u32::from(b'a')));
        let block = if second_code_ends_the_block {
            one(zeros(zeros(block, 138), 20))
        } else {
            zeros(zeros(one(block), 138), 20)
        };
        one(block).code(0, 1).code(0, 1).code(1, 1).bytes
    }

    #[test]
    fn a_block_whose_codes_never_end_it_is_refused_before_it_makes_anything() {
        let after_a_block = |ends| {
            with_a_dynamic_block_of_two_letters(
                BitWriter::default().fixed_block_of(b"before", 0),
                ends,
            )
        };
        for (piece, room) in PIECES_AND_ROOMS {
            assert_eq!(
                inflated_raw(&after_a_block(true), piece, room),
                (b"beforeaa".to_vec(), Last::Ended)
            );
            assert_eq!(
                inflated_raw(&after_a_block(false), piece, room),
                (b"before".to_vec(), Last::Corrupt)
            );
        }
    }

    #[test]
    fn the_first_block_of_a_zlib_stream_is_refused_when_its_codes_never_end_it() {
        const CHECKSUM_OF_TWO_LETTERS: [u8; 4] = [0x01, 0x25, 0x00, 0xc3];
        for (piece, room) in PIECES_AND_ROOMS {
            for (ends, expected) in [
                (true, (b"aa".to_vec(), Last::Ended)),
                (false, (Vec::new(), Last::Corrupt)),
            ] {
                let stream = [
                    with_a_dynamic_block_of_two_letters(after_a_zlib_header(), ends),
                    CHECKSUM_OF_TWO_LETTERS.to_vec(),
                ]
                .concat();
                let mut inflater = Inflater::new(InflatedFormat::Zlib, WorkMeter::unlimited());

                assert_eq!(
                    by_the_inflater(&mut inflater, &stream, piece, &[room]),
                    expected,
                    "{piece} bytes at a time"
                );
            }
        }
    }

    #[test]
    fn a_reset_leaves_nothing_of_the_last_stream_in_the_window() {
        let mut sequence = Sequence(5);
        let mut inflater = Inflater::new(InflatedFormat::Raw, WorkMeter::unlimited());
        let mut wrote = 0;
        for round in 0..3_000 {
            let mut data = vec![0u8; 1 + sequence.below([40, 900, 70_000][round % 3])];
            let letters = [2, 256][round % 2];
            for byte in &mut data {
                *byte = 1 + u8::try_from(sequence.below(letters).min(254)).unwrap();
            }
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&data).unwrap();
            let mut stream = encoder.finish().unwrap();
            for _ in 0..sequence.below(3) {
                let at = sequence.below(stream.len());
                stream[at] ^= 1 << sequence.below(8);
            }
            let mut out = vec![0u8; 1 + sequence.below(9_000)];
            let mut read = 0;
            for _ in 0..=sequence.below(12) {
                let before = inflater.total_in();
                let outcome = inflater.inflate(&stream[read..], &mut out);
                read += usize::try_from(inflater.total_in() - before).unwrap();
                if outcome != Inflated::Progressed {
                    break;
                }
            }
            wrote += usize::from(inflater.window.iter().any(|byte| *byte != 0));
            inflater.reset(InflatedFormat::Raw);
            assert!(
                inflater.window.iter().all(|byte| *byte == 0),
                "round {round}"
            );
        }
        assert!(wrote > 2_000, "{wrote}");
    }

    #[test]
    fn a_reset_window_holds_nothing_of_a_stream_written_to_it_in_pieces() {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::none());
        encoder.write_all(&[b'a'; 9_000]).unwrap();
        let stream = encoder.finish().unwrap();
        let mut inflater = Inflater::new(InflatedFormat::Zlib, WorkMeter::unlimited());
        let mut output = [0u8; 4_096];
        for piece in stream.chunks(1_000) {
            let mut read = 0;
            while read < piece.len() {
                let before = inflater.total_in();
                inflater.inflate(&piece[read..], &mut output);
                read += usize::try_from(inflater.total_in() - before).unwrap();
            }
        }
        assert_eq!(inflater.window[8_000], b'a');
        inflater.reset(InflatedFormat::Zlib);
        assert!(inflater.window.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn an_inflater_whose_work_was_spent_inflates_another_stream_paid_for() {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"paid for").unwrap();
        let stream = encoder.finish().unwrap();
        let mut output = [0u8; 64];
        let mut inflater = Inflater::new(InflatedFormat::Zlib, WorkMeter::allowing(0));
        assert_eq!(inflater.inflate(&stream, &mut output), Inflated::WorkSpent);
        inflater.begin_another(InflatedFormat::Zlib, WorkMeter::unlimited());
        assert_eq!(inflater.inflate(&stream, &mut output), Inflated::Ended);
        assert_eq!(&output[..8], b"paid for");
    }

    #[test]
    fn a_stream_after_a_reset_is_refused_when_its_first_block_can_never_end() {
        let never_ends = with_a_dynamic_block_of_two_letters(BitWriter::default(), false);
        let zlib_never_ends = with_a_dynamic_block_of_two_letters(after_a_zlib_header(), false);
        let whole = BitWriter::default().fixed_block_of(b"before", 1).bytes;
        let cut_inside_a_dynamic_header =
            with_a_dynamic_block_of_two_letters(BitWriter::default(), true)[..4].to_vec();
        for (piece, room) in PIECES_AND_ROOMS {
            for (earlier, how_it_ends) in [
                (&whole, Last::Ended),
                (&cut_inside_a_dynamic_header, Last::Stalled),
                (&never_ends, Last::Corrupt),
            ] {
                for (format, stream) in [
                    (InflatedFormat::Raw, &never_ends),
                    (InflatedFormat::Zlib, &zlib_never_ends),
                ] {
                    let mut inflater = Inflater::new(InflatedFormat::Raw, WorkMeter::unlimited());
                    let (_, last) = by_the_inflater(&mut inflater, earlier, piece, &[room]);
                    assert_eq!(last, how_it_ends);

                    inflater.reset(format);

                    assert_eq!(
                        by_the_inflater(&mut inflater, stream, piece, &[room]),
                        (Vec::new(), Last::Corrupt),
                        "{format:?} after a stream that ended as {how_it_ends:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_header_giving_no_code_a_length_is_refused_only_once_every_length_is_read() {
        const HEADER_BITS: u32 = 3 + 14 + 4 * 3;
        const CODES: u32 = 257 + 1;
        let before = BitWriter::default().fixed_block_of(b"before", 0);
        let header_starts_at = before.filled;
        let header = before.bits(1, 1).bits(2, 2).bits(0, HEADER_BITS - 3);
        let mut stream = (0..CODES).fold(header, |block, _| block.bits(0, 1)).bytes;
        stream.extend_from_slice(&[0; 8]);
        let every_length_read =
            usize::try_from((header_starts_at + HEADER_BITS + CODES).div_ceil(8)).unwrap();
        for (piece, room) in PIECES_AND_ROOMS {
            for cut in every_length_read - 34..stream.len() {
                let last = if cut < every_length_read {
                    Last::Stalled
                } else {
                    Last::Corrupt
                };
                assert_eq!(
                    inflated_raw(&stream[..cut], piece, room),
                    (b"before".to_vec(), last),
                    "{cut} bytes, {piece} at a time"
                );
            }
        }
    }

    #[test]
    fn a_zlib_header_that_is_none_is_refused_whatever_block_follows() {
        const DYNAMIC_BLOCK_GIVING_NO_CODE_A_LENGTH: [u8; 8] = [0x05, 0, 0, 0, 0, 0, 0, 0];
        for (header, last) in [
            (ZLIB_HEADER, Last::Stalled),
            ([0x78, 0x02], Last::Corrupt),
            ([0x77, 0x02], Last::Corrupt),
            ([0x88, 0x1c], Last::Corrupt),
            ([0x78, 0x20], Last::Corrupt),
        ] {
            let stream = [&header[..], &DYNAMIC_BLOCK_GIVING_NO_CODE_A_LENGTH].concat();
            for (piece, room) in PIECES_AND_ROOMS {
                let mut inflater = Inflater::new(InflatedFormat::Zlib, WorkMeter::unlimited());
                assert_eq!(
                    by_the_inflater(&mut inflater, &stream, piece, &[room]),
                    (Vec::new(), last.clone()),
                    "{header:02x?}"
                );
            }
        }
    }

    #[test]
    fn a_header_of_more_codes_than_there_are_is_refused_at_once() {
        for (literal_lengths, distances) in [(30, 0), (0, 30), (31, 31)] {
            let stream = BitWriter::default()
                .fixed_block_of(b"before", 0)
                .bits(1, 1)
                .bits(2, 2)
                .bits(literal_lengths, 5)
                .bits(distances, 5)
                .bits(0, 4 + 4 * 3)
                .bytes;
            for (piece, room) in PIECES_AND_ROOMS {
                assert_eq!(
                    inflated_raw(&stream, piece, room),
                    (b"before".to_vec(), Last::Corrupt)
                );
            }
        }
    }

    #[test]
    fn a_zlib_stream_cut_anywhere_has_its_data_whole_only_once_every_byte_is_made() {
        const CHECKSUM_BYTES: usize = 4;
        let mut sequence = Sequence(0xc075);
        for (length, level) in [(1, 6), (300, 0), (300, 1), (3000, 9)] {
            let body = body(&mut sequence, length, 7);
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(level));
            encoder.write_all(&body).unwrap();
            encoder.flush().unwrap();
            let flushed = encoder.get_ref().len();
            let stream = encoder.finish().unwrap();
            for cut in 0..=stream.len() {
                let mut inflater = Inflater::new(InflatedFormat::Zlib, WorkMeter::unlimited());
                let (output, _) = by_the_inflater(&mut inflater, &stream[..cut], 100, &[1000]);
                let whole = inflater.ran_out_with_its_data_whole();
                let case = format!(
                    "{length} bytes at level {level}, {cut} of {} bytes",
                    stream.len()
                );

                assert!(!whole || output == body, "{case}");
                if cut == flushed || (stream.len() - CHECKSUM_BYTES..stream.len()).contains(&cut) {
                    assert!(whole, "{case}");
                }
                if cut == stream.len() {
                    assert!(!whole, "{case}: it did not run out");
                }
            }
        }
    }

    #[test]
    fn a_flushed_stream_that_fills_the_window_has_its_data_whole() {
        for length in [
            WINDOW_BYTES - 1,
            WINDOW_BYTES,
            WINDOW_BYTES + 1,
            2 * WINDOW_BYTES,
        ] {
            let flushed = deflated_and_flushed(&vec![b'a'; length], Compression::none());
            for (stream, whole) in [(&flushed[..], true), (&flushed[..length / 2], false)] {
                for room in [1000, WINDOW_BYTES, 3 * WINDOW_BYTES] {
                    let mut inflater = Inflater::new(InflatedFormat::Zlib, WorkMeter::unlimited());
                    by_the_inflater(&mut inflater, stream, stream.len(), &[room]);
                    assert_eq!(
                        inflater.ran_out_with_its_data_whole(),
                        whole,
                        "{length} bytes, {} given, {room} at a time",
                        stream.len()
                    );
                }
            }
        }
    }

    fn deflated_and_flushed(body: &[u8], level: Compression) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), level);
        encoder.write_all(body).unwrap();
        encoder.flush().unwrap();
        encoder.get_ref().clone()
    }

    #[test]
    fn a_stream_that_runs_out_after_a_blocks_end_has_its_data_whole() {
        const SYNC_FLUSH: &[u8] = &[0, 0, 0xff, 0xff];
        let one_block = || BitWriter::default().fixed_block_of(b"abcd", 0);
        let flushed = [&one_block().bytes, SYNC_FLUSH].concat();
        let after_the_flush = |more: &[u8]| [&flushed, more].concat();
        let flushed_with_an_empty_fixed_block =
            |bits| one_block().bits(0, 1).bits(1, 2).bits(0, bits).bytes;
        for (stream, whole, case) in [
            (after_the_flush(b""), true, "a flush"),
            (after_the_flush(b"\n"), true, "a flush and a line feed"),
            (after_the_flush(b"\r\n"), true, "a flush and a line end"),
            (after_the_flush(b"\r"), true, "a flush and a return"),
            (
                after_the_flush(b"\n\n"),
                false,
                "a flush and two line feeds",
            ),
            (after_the_flush(&[0]), false, "a flush and part of a block"),
            (after_the_flush(&[2]), true, "a flush and an empty block"),
            (after_the_flush(&[4]), false, "a flush and a block's start"),
            (one_block().bytes, true, "a block"),
            (one_block().bits(0b101, 3).bytes, false, "a block and more"),
            (
                flushed_with_an_empty_fixed_block(3),
                true,
                "a partial flush",
            ),
            (
                BitWriter::default().bits(1, 1).bits(1, 2).bytes,
                false,
                "a block's first bits",
            ),
            (
                [&flushed_with_an_empty_fixed_block(3)[..], b"\r\n"].concat(),
                true,
                "a partial flush and a line end",
            ),
        ] {
            for piece in [1, 2, 100] {
                let mut inflater = Inflater::new(InflatedFormat::Raw, WorkMeter::unlimited());
                let (_, last) = by_the_inflater(&mut inflater, &stream, piece, &[100]);
                assert_eq!(last, Last::Stalled, "{case}");
                assert_eq!(inflater.ran_out_with_its_data_whole(), whole, "{case}");

                inflater.reset(InflatedFormat::Raw);
                by_the_inflater(&mut inflater, b"", piece, &[100]);
                assert!(!inflater.ran_out_with_its_data_whole(), "after {case}");
            }
        }
    }

    #[test]
    fn a_stream_damaged_anywhere_gives_what_the_strict_decoder_gives() {
        const BYTES_ENOUGH_TO_END_ANY_BLOCK_HEADER: usize = 64;
        let mut sequence = Sequence(0xba5e);
        for case in 0..6_000 {
            let zlib = case % 2 == 0;
            let length = sequence.below(1200);
            let alphabet = 1 + sequence.below(12);
            let blocks: Vec<Vec<u8>> = (0..=sequence.below(3))
                .map(|_| body(&mut sequence, length, alphabet))
                .collect();
            let level = level(&mut sequence);
            let mut stream = deflated(&blocks, level, zlib);
            for _ in 0..=sequence.below(3) {
                let reach = [stream.len(), 60, 12][sequence.below(3)].min(stream.len());
                let at = sequence.below(reach);
                stream[at] ^= 1 << sequence.below(8);
            }
            stream.extend_from_slice(&[0; BYTES_ENOUGH_TO_END_ANY_BLOCK_HEADER]);
            let piece = 1 + sequence.below(400);
            let room = 1 + sequence.below(3000);

            Compared::damaged(&stream, zlib, piece, &[room]).assert_same(case);
        }
    }
}
