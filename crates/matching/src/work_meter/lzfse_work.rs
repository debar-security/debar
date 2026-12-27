use super::instructions::each;

const INSTRUCTIONS_FOR_AN_LZFSE_STREAM: u64 = 3_000;
const INSTRUCTIONS_FOR_AN_LZFSE_FILL: u64 = 500;
const INSTRUCTIONS_FOR_AN_LZFSE_BLOCK_HEADER: u64 = 300;
const INSTRUCTIONS_FOR_AN_LZFSE_WEIGHT: u64 = 6;
const INSTRUCTIONS_FOR_AN_LZFSE_WEIGHT_UNPACKED: u64 = 40;
const INSTRUCTIONS_FOR_AN_LZFSE_STATE: u64 = 28;
const INSTRUCTIONS_FOR_AN_LZFSE_LITERAL: u64 = 23;
const INSTRUCTIONS_FOR_AN_LZFSE_COMMAND: u64 = 370;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzfseWork {
    Stream,
    Fill,
    BlockHeader,
    Weights { weights: usize },
    WeightsUnpacked { weights: usize },
    States { states: usize },
    Literals { literals: usize },
    Commands { commands: u32 },
}

impl LzfseWork {
    pub(super) fn instructions(self) -> u64 {
        match self {
            Self::Stream => INSTRUCTIONS_FOR_AN_LZFSE_STREAM,
            Self::Fill => INSTRUCTIONS_FOR_AN_LZFSE_FILL,
            Self::BlockHeader => INSTRUCTIONS_FOR_AN_LZFSE_BLOCK_HEADER,
            Self::Weights { weights } => each(weights, INSTRUCTIONS_FOR_AN_LZFSE_WEIGHT),
            Self::WeightsUnpacked { weights } => {
                each(weights, INSTRUCTIONS_FOR_AN_LZFSE_WEIGHT_UNPACKED)
            }
            Self::States { states } => each(states, INSTRUCTIONS_FOR_AN_LZFSE_STATE),
            Self::Literals { literals } => each(literals, INSTRUCTIONS_FOR_AN_LZFSE_LITERAL),
            Self::Commands { commands } => {
                u64::from(commands).saturating_mul(INSTRUCTIONS_FOR_AN_LZFSE_COMMAND)
            }
        }
    }
}
