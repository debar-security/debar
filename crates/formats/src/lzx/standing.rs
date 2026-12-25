use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::compressed_input::CompressedBytes;
use crate::lzx::calls::{calls_translated_forth, translation_can_be_undone};
use crate::lzx::{
    ALIGNED_SYMBOLS, Block, BlockKind, Ending, Halt, LZX_FRAME_BYTES, LzxFrames, REPEATED_OFFSETS,
};
use crate::object::Object;

pub struct LzxStanding {
    handed_out: u64,
    bit_buffer: u64,
    bits_left: u32,
    depends_on_where_it_started: bool,
    header_read: bool,
    translation_size: u32,
    translation_possible: bool,
    frames_decoded: u64,
    produced: u64,
    repeated: [usize; REPEATED_OFFSETS],
    main_lengths: Vec<u8>,
    length_lengths: Vec<u8>,
    aligned_lengths: Option<[u8; ALIGNED_SYMBOLS]>,
    block: Option<Block>,
}

impl LzxStanding {
    pub fn bytes_held(&self) -> u64 {
        let lengths = self
            .main_lengths
            .capacity()
            .saturating_add(self.length_lengths.capacity());
        u64::try_from(size_of::<Self>().saturating_add(lengths)).unwrap_or(u64::MAX)
    }

    pub const fn compressed_bytes_taken(&self) -> u64 {
        self.handed_out
    }
}

impl<B: CompressedBytes> LzxFrames<'_, B> {
    pub fn standing(&self) -> Option<LzxStanding> {
        let undone = !self.translation_possible || translation_can_be_undone(self.translation_size);
        if self.ending != Ending::Going || self.input.handing_out_bytes_after_its_end() || !undone {
            return None;
        }
        Some(LzxStanding {
            handed_out: self.input.bytes_handed_out(),
            bit_buffer: self.bit_buffer,
            bits_left: self.bits_left,
            depends_on_where_it_started: self.depends_on_where_it_started,
            header_read: self.header_read,
            translation_size: self.translation_size,
            translation_possible: self.translation_possible,
            frames_decoded: self.frames_decoded,
            produced: self.produced,
            repeated: self.repeated,
            main_lengths: without_the_zeros_at_the_end(&self.main_lengths),
            length_lengths: without_the_zeros_at_the_end(&self.length_lengths),
            aligned_lengths: self.codes.as_ref().and_then(|codes| codes.aligned_lengths),
            block: self.block,
        })
    }

    pub fn history_wanted(&self, standing: &LzxStanding) -> u64 {
        standing
            .produced
            .min(u64::try_from(self.window_size).unwrap_or(u64::MAX))
    }

    pub fn go_on_from(
        &mut self,
        standing: &LzxStanding,
        made: &Object<'_>,
    ) -> Result<bool, InputError> {
        self.input.gone_on_after(standing.handed_out);
        self.bit_buffer = standing.bit_buffer;
        self.bits_left = standing.bits_left;
        self.depends_on_where_it_started = standing.depends_on_where_it_started;
        self.header_read = standing.header_read;
        self.translation_size = standing.translation_size;
        self.translation_possible = standing.translation_possible;
        self.frames_decoded = standing.frames_decoded;
        self.produced = standing.produced;
        self.repeated = standing.repeated;
        copied_to_the_start(&standing.main_lengths, &mut self.main_lengths);
        copied_to_the_start(&standing.length_lengths, &mut self.length_lengths);
        self.block = standing.block;
        self.with_the_history(made)?;
        let needs_no_codes = self
            .block
            .is_none_or(|block| block.remaining == 0 || block.kind == BlockKind::Uncompressed);
        if needs_no_codes {
            return Ok(true);
        }
        match self.built_codes(standing.aligned_lengths) {
            Ok(built) => {
                self.codes = Some(built);
                Ok(true)
            }
            Err(Halt::Input(error)) => Err(error),
            Err(Halt::InputFailed | Halt::Malformed) => Ok(false),
        }
    }

    fn with_the_history(&mut self, made: &Object<'_>) -> Result<(), InputError> {
        let frame_bytes = u64::try_from(LZX_FRAME_BYTES).unwrap_or(u64::MAX);
        let made_from = self.produced.saturating_sub(made.length());
        let mut at = made_from;
        while at < self.produced {
            let length = self.produced.saturating_sub(at).min(frame_bytes);
            made.charge_decoding(DecodingWork::LzxWindowFilledAgain { bytes: length })?;
            let held_at = self.place_in_the_window(at);
            let held_through = held_at.saturating_add(usize::try_from(length).unwrap_or(0));
            if let Some(into) = self.window.bytes_mut(held_at..held_through) {
                made.read_at(at.saturating_sub(made_from), into)?;
                if self.translation_possible {
                    calls_translated_forth(
                        into,
                        at.checked_div(frame_bytes).unwrap_or(0),
                        at,
                        self.translation_size,
                        self.input.tally(),
                    )?;
                }
            }
            at = at.saturating_add(length);
        }
        self.frame_start = self.place_in_the_window(self.produced);
        self.window_position = self.frame_start;
        Ok(())
    }

    fn place_in_the_window(&self, produced: u64) -> usize {
        u64::try_from(self.window_size)
            .ok()
            .and_then(|window| produced.checked_rem(window))
            .and_then(|at| usize::try_from(at).ok())
            .unwrap_or(0)
    }
}

fn without_the_zeros_at_the_end(lengths: &[u8]) -> Vec<u8> {
    let end = lengths
        .iter()
        .rposition(|length| *length != 0)
        .map_or(0, |last| last.saturating_add(1));
    lengths.get(..end).unwrap_or_default().to_vec()
}

fn copied_to_the_start(lengths: &[u8], into: &mut [u8]) {
    for (to, from) in into.iter_mut().zip(lengths) {
        *to = *from;
    }
}
