use debar_platform::input::InputError;

use crate::accounts::DecodingEnd;
use crate::decoder_history::DecoderMemory;
use crate::lzma_history::OutputSoFar;
use crate::object::Object;
use crate::pulled::{Pull, Reading};
use crate::seven_zip::coder_bytes::{CoderBytes, CoderHistory, CoderSource, held_for_pieces_of};
use crate::seven_zip::folder::{Decoding, Folder, FourStreamPlan, MainCoder};
use crate::seven_zip::four_streams::{FourStreamBytes, FourStreamSource, SubStream};
use crate::seven_zip::packed_read::PackedRead;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Going,
    Whole,
    Failed,
    HistoryOutgrown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackedStream {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderSource {
    OneCoder(CoderSource),
    FourStreams(FourStreamSource),
}

pub fn packs_from(first_offset: u64, sizes: &[u64], count: usize) -> Option<Vec<PackedStream>> {
    let mut offset = first_offset;
    let mut packs = Vec::new();
    for length in sizes.get(..count)? {
        packs.push(PackedStream {
            offset,
            length: *length,
        });
        offset = offset.wrapping_add(*length);
    }
    Some(packs)
}

pub enum FolderBytes<'o> {
    OneCoder(Box<CoderBytes<'o>>),
    FourStreams(Box<FourStreamBytes<'o>>),
}

impl FolderSource {
    pub fn of(
        decoding: &Decoding,
        folder: &Folder,
        packs: &[PackedStream],
        history: CoderHistory,
    ) -> Option<Self> {
        let length = folder.unpack_size();
        match decoding {
            Decoding::Decoded(plan) => Some(Self::OneCoder(CoderSource {
                main: Some(plan.main),
                branches: plan.branches,
                packed: *packs.first()?,
                length,
                history,
            })),
            Decoding::DecodedInFourStreams(plan) => Self::four_streams(*plan, folder, packs),
            Decoding::Fails | Decoding::Encrypted => Some(Self::failing(length)),
        }
    }

    fn four_streams(plan: FourStreamPlan, folder: &Folder, packs: &[PackedStream]) -> Option<Self> {
        let [main_packed, range, calls_packed, jumps_packed] = packs else {
            return None;
        };
        let [jumps_length, calls_length, main_length, ..] = folder.unpack_sizes.as_slice() else {
            return None;
        };
        Some(Self::FourStreams(FourStreamSource {
            jumps: SubStream {
                coder: plan.jumps,
                packed: *jumps_packed,
                length: *jumps_length,
            },
            calls: SubStream {
                coder: plan.calls,
                packed: *calls_packed,
                length: *calls_length,
            },
            main: SubStream {
                coder: plan.main,
                packed: *main_packed,
                length: *main_length,
            },
            range: *range,
            length: folder.unpack_size(),
        }))
    }

    pub const fn failing(length: u64) -> Self {
        Self::OneCoder(CoderSource {
            main: None,
            branches: None,
            packed: PackedStream {
                offset: 0,
                length: 0,
            },
            length,
            history: CoderHistory::HeldInMemory,
        })
    }

    pub const fn packed_as_its_bytes(self) -> Option<PackedStream> {
        match self {
            Self::OneCoder(CoderSource {
                main: Some(MainCoder::Copy),
                branches: None,
                packed,
                length,
                ..
            }) if packed.length == length => Some(packed),
            Self::OneCoder(_) | Self::FourStreams(_) => None,
        }
    }

    pub fn held_to_decode_it(self) -> u64 {
        let (length, held_by_the_coders) = match self {
            Self::OneCoder(source) => (source.length, source.held_outside_the_decoder_memory()),
            Self::FourStreams(source) => (source.length, source.held_outside_the_decoder_memory()),
        };
        held_for_pieces_of(length).saturating_add(held_by_the_coders)
    }

    pub const fn has_branches(self) -> bool {
        matches!(
            self,
            Self::OneCoder(CoderSource {
                branches: Some(_),
                ..
            })
        )
    }

    pub const fn held_in_memory(self) -> Self {
        match self {
            Self::OneCoder(source) => Self::OneCoder(CoderSource {
                history: CoderHistory::HeldInMemory,
                ..source
            }),
            Self::FourStreams(_) => self,
        }
    }

    pub const fn unfiltered(self) -> Self {
        match self {
            Self::OneCoder(source) => Self::OneCoder(CoderSource {
                branches: None,
                ..source
            }),
            Self::FourStreams(_) => self,
        }
    }
}

impl<'o> FolderBytes<'o> {
    #[must_use]
    pub fn accounting_for_its_end_through(self, read_apart: Option<Object<'o>>) -> Self {
        match self {
            Self::OneCoder(bytes) => {
                Self::OneCoder(Box::new(bytes.accounting_for_its_end_through(read_apart)))
            }
            Self::FourStreams(bytes) => {
                Self::FourStreams(Box::new(bytes.accounting_for_its_end_through(read_apart)))
            }
        }
    }

    pub fn new(
        archive: Object<'o>,
        source: FolderSource,
        reading: Reading,
        decoder_memory: DecoderMemory,
    ) -> Result<Self, InputError> {
        Ok(match source {
            FolderSource::OneCoder(source) => Self::OneCoder(Box::new(CoderBytes::new(
                archive,
                source,
                reading,
                decoder_memory,
            )?)),
            FolderSource::FourStreams(source) => Self::FourStreams(Box::new(FourStreamBytes::new(
                archive,
                source,
                reading,
                decoder_memory,
            ))),
        })
    }

    pub fn ending(&self) -> Ending {
        match self {
            Self::OneCoder(bytes) => bytes.ending(),
            Self::FourStreams(bytes) => bytes.ending(),
        }
    }

    pub fn packed_read(&self) -> PackedRead {
        let (windows, used_up) = match self {
            Self::OneCoder(bytes) => (vec![bytes.packed_read()], true),
            Self::FourStreams(bytes) => (bytes.packed_read(), bytes.used_its_streams_up()),
        };
        let whole = self.ending() == Ending::Whole && !self.ended_short() && used_up;
        PackedRead::new(
            windows,
            if whole {
                DecodingEnd::WhereTheFormatEndsIt
            } else {
                DecodingEnd::BeforeIt
            },
        )
    }

    pub fn ended_short(&self) -> bool {
        match self {
            Self::OneCoder(bytes) => bytes.ended_short(),
            Self::FourStreams(bytes) => bytes.ended_short(),
        }
    }

    pub fn failed_then_cut_by_the_history(&self) -> bool {
        match self {
            Self::OneCoder(_) => false,
            Self::FourStreams(bytes) => bytes.failed_then_cut_by_the_history(),
        }
    }

    pub fn only_zeros_left(&self) -> Option<u64> {
        match self {
            Self::OneCoder(bytes) => bytes.only_zeros_left(),
            Self::FourStreams(bytes) => bytes.only_zeros_left(),
        }
    }
}

impl FolderBytes<'_> {
    pub fn pull_reading_back(
        &mut self,
        into: &mut Vec<u8>,
        kept: &dyn OutputSoFar,
    ) -> Result<bool, InputError> {
        match self {
            Self::OneCoder(bytes) => bytes.pull_reading_back(into, Some(kept)),
            Self::FourStreams(bytes) => bytes.pull(into),
        }
    }
}

impl Pull for FolderBytes<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        match self {
            Self::OneCoder(bytes) => bytes.pull(into),
            Self::FourStreams(bytes) => bytes.pull(into),
        }
    }
}
