use debar_matching::{ByteWork, WorkMeter};
use lzma_rust2::FilterConfig;
use lzma_rust2::filter::StreamFilter;

use crate::beyond_the_reference::refused;
use crate::branch_checkpoints::{BranchCheckpoints, SequentialBranches, SequentialConversion};
use crate::context::ModuleContext;
use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::filter_chain::FilterChain;
use crate::filtered_history::{FilterUndone, FilteredOutputKept};
use crate::limits::Limit;
use crate::lzma_decoder::{LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop};
use crate::lzma_history::{OutputKept, OutputSoFar, RECENT_OUTPUT_BYTES};
use crate::module::ModuleError;
use crate::nullsoft_installer::block_stream::StreamEnd;
use crate::nullsoft_installer::packed::{MoreInput, Packed};

pub const LARGEST_DICTIONARY: u32 = 1 << 30;
const PROPERTIES_BYTES: usize = 5;
const MOST_BYTES_A_FILTER_HOLDS: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterByte {
    NotWritten,
    Written,
}

pub struct LzmaBlock {
    decoder: LzmaDecoder,
    branches: Option<FilterChain>,
    undone: FilterUndone,
    needed_the_last_bytes_at: Option<u64>,
    is_refused: bool,
    history: DecoderMemory,
    _tables: HistoryCharged,
}

pub enum LzmaStart {
    Started(Box<LzmaBlock>),
    NotLzma,
    CutShort,
}

impl LzmaBlock {
    pub fn starting(
        packed: &mut Packed<'_>,
        filter_byte: FilterByte,
        context: &ModuleContext,
        work: &WorkMeter,
    ) -> Result<LzmaStart, ModuleError> {
        let filter_bytes = match filter_byte {
            FilterByte::NotWritten => 0,
            FilterByte::Written => 1,
        };
        let wanted = PROPERTIES_BYTES.saturating_add(filter_bytes);
        let mut needed_the_last_bytes_at = None;
        while packed.unread().len() < wanted {
            match packed.more()? {
                MoreInput::Came => {}
                MoreInput::PausedBefore => needed_the_last_bytes_at = Some(0),
                MoreInput::NoneLeft => return Ok(LzmaStart::CutShort),
            }
        }
        let (filter, properties) = packed.unread().split_at(filter_bytes);
        let filtered = match filter {
            [] | [0] => false,
            [1] => true,
            _ => return Ok(LzmaStart::NotLzma),
        };
        let Some(&[lc_lp_pb, d0, d1, d2, d3]) = properties.get(..PROPERTIES_BYTES) else {
            return Ok(LzmaStart::NotLzma);
        };
        let dictionary = u32::from_le_bytes([d0, d1, d2, d3]);
        let Some(properties) =
            LzmaProperties::read(lc_lp_pb, dictionary).filter(|_| dictionary <= LARGEST_DICTIONARY)
        else {
            return Ok(LzmaStart::NotLzma);
        };
        packed.take(wanted);
        let tables = context.decoder_memory_charged(properties.probability_bytes());
        let tables = tables.map_err(refused)?;
        let history = DecoderMemory::of_its_own(RECENT_OUTPUT_BYTES);
        let decoder = LzmaDecoder::new(
            properties,
            LzmaBounds {
                most_output: RECENT_OUTPUT_BYTES,
                history: history.clone(),
            },
            work.clone(),
        )
        .map_err(|_| history_outgrown())?;
        let branches = filtered.then(|| {
            let x86 = FilterConfig::new_bcj_x86(0);
            FilterChain::decoding_in_order(StreamFilter::new(&x86).into_iter().collect())
        });
        let undone = if filtered {
            let x86 = SequentialConversion {
                branches: SequentialBranches::X86,
                start: 0,
            };
            FilterUndone::SequentialBranches(BranchCheckpoints::new(x86, dictionary))
        } else {
            FilterUndone::NoFilter
        };
        Ok(LzmaStart::Started(Box::new(Self {
            decoder,
            branches,
            undone,
            needed_the_last_bytes_at,
            is_refused: false,
            history,
            _tables: tables,
        })))
    }

    pub const fn needed_the_last_bytes_at(&self) -> Option<u64> {
        self.needed_the_last_bytes_at
    }

    pub fn bytes_held(&self) -> u64 {
        let filter = match &self.undone {
            FilterUndone::SequentialBranches(checkpoints) => {
                MOST_BYTES_A_FILTER_HOLDS.saturating_add(checkpoints.bytes_held())
            }
            FilterUndone::NoFilter | FilterUndone::Delta(_) | FilterUndone::Branches(_) => 0,
        };
        self.history.held().saturating_add(filter)
    }

    pub const fn is_refused(&self) -> bool {
        self.is_refused
    }

    pub fn bytes_left_of_a_copy(&self) -> u64 {
        self.decoder.bytes_left_of_a_copy()
    }

    pub fn taken_up_to_its_last_symbol(&self, packed: &Packed<'_>) -> u64 {
        let behind = self.decoder.bytes_read_behind_the_symbol_looked_at();
        packed.taken().saturating_sub(behind)
    }

    pub fn decode(
        &mut self,
        packed: &mut Packed<'_>,
        fresh: &mut Vec<u8>,
        room: usize,
        kept: &dyn OutputSoFar,
        work: &WorkMeter,
    ) -> Result<Option<StreamEnd>, ModuleError> {
        let decoded = self.decoder.decode_reading_back(
            packed.unread(),
            fresh,
            room,
            &mut FilteredOutputKept {
                kept: OutputKept {
                    kept_so_far: kept,
                    output_starts_at: 0,
                    work,
                },
                filter: &self.undone,
            },
        )?;
        packed.take(decoded.consumed);
        let ended = match decoded.stop {
            LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch => None,
            LzmaStop::EndMarker => Some(StreamEnd::WhereItSaysSo),
            LzmaStop::EndMarkerUnfinished => Some(StreamEnd::Damaged),
            LzmaStop::Corrupt => {
                self.is_refused = true;
                Some(StreamEnd::Damaged)
            }
            LzmaStop::HistoryOutgrown => return Err(history_outgrown()),
            LzmaStop::InputShort => match packed.more()? {
                MoreInput::Came => None,
                MoreInput::PausedBefore => {
                    self.needed_the_last_bytes_at = Some(self.decoder.produced());
                    None
                }
                MoreInput::NoneLeft if self.decoder.ended_cleanly() => {
                    Some(StreamEnd::WhereItSaysSo)
                }
                MoreInput::NoneLeft => Some(StreamEnd::InputUsedUp),
            },
        };
        self.filter(fresh, ended.is_some(), work)?;
        Ok(ended)
    }

    fn filter(
        &mut self,
        fresh: &mut Vec<u8>,
        at_the_end: bool,
        work: &WorkMeter,
    ) -> Result<(), ModuleError> {
        let Some(branches) = &mut self.branches else {
            return Ok(());
        };
        let decoded = std::mem::take(fresh);
        branches.push(&decoded, fresh);
        if at_the_end {
            branches.finish(fresh);
        }
        if let FilterUndone::SequentialBranches(checkpoints) = &mut self.undone {
            checkpoints.observe(fresh);
        }
        let converted = u64::try_from(decoded.len()).unwrap_or(u64::MAX);
        work.charge_bytes_within_the_budget(ByteWork::ConvertedAgain, converted)?;
        Ok(())
    }
}

const fn history_outgrown() -> ModuleError {
    refused(Limit::LargestDecoderHistory)
}
