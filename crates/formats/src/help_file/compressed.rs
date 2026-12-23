use debar_platform::input::{InputError, ObjectBytes};

use crate::compressed_input::CompressedBytes;
use crate::decoder_history::DecoderHistory;
use crate::help_file::section::Section;
use crate::lzx::{LZX_STARTING_WORK, LzxFrames, LzxWindow, StartsAnLzxFolder};
use crate::object::Object;

pub struct CompressedFrom {
    at: u64,
    read_before_up_to: u64,
    read_up_to: u64,
    decoded_length: Option<u64>,
}

impl CompressedBytes for CompressedFrom {
    fn read_into(
        &mut self,
        object: &Object<'_>,
        wanted: u64,
        into: &mut Vec<u8>,
    ) -> Result<bool, InputError> {
        let length = object.length().saturating_sub(self.at).min(wanted);
        into.resize(usize::try_from(length).unwrap_or(0), 0);
        if self.at < self.read_before_up_to {
            object.read_again_at(self.at, into)?;
        } else {
            object.read_at(self.at, into)?;
        }
        self.at = self.at.saturating_add(length);
        self.read_up_to = self.at;
        Ok(true)
    }

    fn read_up_to(&self) -> u64 {
        self.read_up_to
    }

    fn declared_decoded_length(&self) -> Option<u64> {
        self.decoded_length
    }
}

const UNITS_FOR_A_DECODER_STARTED: u64 = 600;

pub fn charge_a_decoder_started(file: &Object<'_>) -> Result<(), InputError> {
    file.charge_decoded(LZX_STARTING_WORK)?;
    file.work()
        .charge_within_the_budget(UNITS_FOR_A_DECODER_STARTED)
}

pub struct SectionFrom {
    window: LzxWindow,
    frames_between_starts: std::num::NonZeroU64,
    compressed_at: u64,
    decoded_length: Option<u64>,
}

impl SectionFrom {
    pub const fn of(section: &Section, compressed_at: u64, decoded_length: Option<u64>) -> Self {
        Self {
            window: section.window,
            frames_between_starts: section.interval_frames,
            compressed_at,
            decoded_length,
        }
    }
}

impl StartsAnLzxFolder for SectionFrom {
    type Compressed = CompressedFrom;

    fn window_bytes(&self) -> usize {
        self.window.bytes()
    }

    fn frames<'o>(
        &self,
        file: &Object<'o>,
        read_before_up_to: u64,
        whole_window: DecoderHistory,
    ) -> Option<LzxFrames<'o, CompressedFrom>> {
        let compressed = CompressedFrom {
            at: self.compressed_at,
            read_before_up_to,
            read_up_to: 0,
            decoded_length: self.decoded_length,
        };
        Some(
            LzxFrames::new(file.clone(), compressed, self.window, whole_window)
                .starting_afresh_every(self.frames_between_starts)
                .paid_for_whether_or_not_it_is_scanned(),
        )
    }
}
