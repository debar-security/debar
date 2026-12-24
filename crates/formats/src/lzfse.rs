mod block_header;
mod coded_matches;
mod commands;
mod feed;
mod finite_states;
mod lzvn;
mod output;
mod stored_bytes;

use debar_matching::{LzfseWork, SetupWork};
use debar_platform::input::InputError;

use crate::decoder_history::DecoderMemory;
use crate::decoding::{Decoding, Filled};
use crate::limits::Limit;
use crate::lzfse::block_header::{BlockHeader, MOST_PACKED_WEIGHT_BYTES, PackedHeader, SYMBOLS};
use crate::lzfse::coded_matches::{BlockBytes, CodedMatches};
use crate::lzfse::commands::{Block, Progress};
use crate::lzfse::feed::Feed;
use crate::lzfse::lzvn::LzvnOpcodes;
use crate::lzfse::output::{EarlierOutput, Output};
use crate::lzfse::stored_bytes::StoredBytes;
use crate::object::Object;

const STORED_BLOCK: [u8; 4] = *b"bvx-";
const PLAIN_BLOCK: [u8; 4] = *b"bvx1";
const PACKED_BLOCK: [u8; 4] = *b"bvx2";
const LZVN_BLOCK: [u8; 4] = *b"bvxn";
const END_OF_STREAM: [u8; 4] = *b"bvx$";
const EARLIER_OUTPUT_BYTES: usize = 256 * 1024;
const LZVN_EARLIER_OUTPUT_BYTES: usize = 64 * 1024;

pub struct Lzfse<'o> {
    feed: Feed<'o>,
    earlier: EarlierOutput,
    state: State,
}

enum State {
    BetweenBlocks(Box<BlockBytes>),
    Stored(Block<StoredBytes>, Box<BlockBytes>),
    Lzvn(Block<LzvnOpcodes>, Box<BlockBytes>),
    BareLzvn(Block<LzvnOpcodes>),
    Matches(Block<CodedMatches>),
    Ended(Decoding),
}

enum Step {
    RoomNeeded(State),
    Next(State),
}

pub enum Stop {
    CutShort,
    Failed,
    NotRead(InputError),
}

impl From<InputError> for Stop {
    fn from(error: InputError) -> Self {
        Self::NotRead(error)
    }
}

impl<'o> Lzfse<'o> {
    pub fn new(compressed: Object<'o>, memory: &DecoderMemory) -> Result<Self, Limit> {
        Self::starting(compressed, memory, EARLIER_OUTPUT_BYTES, |memory| {
            Ok(State::BetweenBlocks(Box::new(BlockBytes::charged_to(
                memory,
            )?)))
        })
    }

    pub fn bare_lzvn(compressed: Object<'o>, memory: &DecoderMemory) -> Result<Self, Limit> {
        Self::starting(compressed, memory, LZVN_EARLIER_OUTPUT_BYTES, |_| {
            Ok(State::BareLzvn(Block::declaring_nothing(
                LzvnOpcodes::until_their_end(),
            )))
        })
    }

    fn starting(
        compressed: Object<'o>,
        memory: &DecoderMemory,
        earlier_output_bytes: usize,
        state: impl FnOnce(&DecoderMemory) -> Result<State, Limit>,
    ) -> Result<Self, Limit> {
        compressed
            .work()
            .charge_setup(SetupWork::Lzfse(LzfseWork::Stream));
        Ok(Self {
            feed: Feed::new(compressed),
            earlier: EarlierOutput::kept_in(memory.history(earlier_output_bytes)?),
            state: state(memory)?,
        })
    }

    pub fn fill(&mut self, into: &mut [u8]) -> Result<Filled, InputError> {
        self.feed.pay(SetupWork::Lzfse(LzfseWork::Fill))?;
        let mut output = Output::new(into, &self.earlier);
        let decoding = loop {
            let state = std::mem::replace(&mut self.state, State::Ended(Decoding::Failed));
            if let State::Ended(decoding) = state {
                self.state = state;
                break decoding;
            }
            self.state = match step(state, &mut self.feed, &mut output) {
                Ok(Step::Next(next)) => next,
                Ok(Step::RoomNeeded(same)) => {
                    self.state = same;
                    break Decoding::Going;
                }
                Err(Stop::CutShort) => State::Ended(Decoding::CutShort),
                Err(Stop::Failed) => State::Ended(Decoding::Failed),
                Err(Stop::NotRead(error)) => return Err(error),
            };
        };
        let written = output.written();
        self.earlier.keep(into.get(..written).unwrap_or_default());
        Ok(Filled { written, decoding })
    }

    #[must_use]
    pub fn bytes_taken(&self) -> u64 {
        self.feed.bytes_taken()
    }
}

fn step(state: State, feed: &mut Feed<'_>, output: &mut Output<'_, '_>) -> Result<Step, Stop> {
    Ok(match state {
        State::Ended(decoding) => Step::Next(State::Ended(decoding)),
        State::BetweenBlocks(bytes) => Step::Next(next_block(bytes, feed)?),
        State::Stored(mut block, bytes) => match block.write(feed, output)? {
            Progress::RoomNeeded => Step::RoomNeeded(State::Stored(block, bytes)),
            Progress::BlockEnded => Step::Next(State::BetweenBlocks(bytes)),
        },
        State::Lzvn(mut block, bytes) => match block.write(feed, output)? {
            Progress::RoomNeeded => Step::RoomNeeded(State::Lzvn(block, bytes)),
            Progress::BlockEnded => Step::Next(State::BetweenBlocks(bytes)),
        },
        State::BareLzvn(mut block) => match block.write(feed, output)? {
            Progress::RoomNeeded => Step::RoomNeeded(State::BareLzvn(block)),
            Progress::BlockEnded => Step::Next(State::Ended(Decoding::Ended)),
        },
        State::Matches(mut block) => match block.write(feed, output)? {
            Progress::RoomNeeded => Step::RoomNeeded(State::Matches(block)),
            Progress::BlockEnded => Step::Next(State::BetweenBlocks(block.into_commands().into())),
        },
    })
}

fn next_block(bytes: Box<BlockBytes>, feed: &mut Feed<'_>) -> Result<State, Stop> {
    feed.pay(SetupWork::Lzfse(LzfseWork::BlockHeader))?;
    Ok(match feed.array()? {
        END_OF_STREAM => State::Ended(Decoding::Ended),
        STORED_BLOCK => {
            let raw_bytes = u32::from_le_bytes(feed.array()?);
            State::Stored(
                Block::declaring(raw_bytes, StoredBytes::declared(raw_bytes)),
                bytes,
            )
        }
        LZVN_BLOCK => {
            let raw_bytes = u32::from_le_bytes(feed.array()?);
            let payload_bytes = u32::from_le_bytes(feed.array()?);
            State::Lzvn(
                Block::declaring(raw_bytes, LzvnOpcodes::within(payload_bytes)),
                bytes,
            )
        }
        PLAIN_BLOCK => {
            feed.pay(SetupWork::Lzfse(LzfseWork::Weights { weights: SYMBOLS }))?;
            let header = BlockHeader::read_plain(&feed.array()?).ok_or(Stop::Failed)?;
            matches_after(&header, bytes, feed)?
        }
        PACKED_BLOCK => {
            feed.pay(SetupWork::Lzfse(LzfseWork::Weights { weights: SYMBOLS }))?;
            let packed = PackedHeader::read(&feed.array()?).ok_or(Stop::Failed)?;
            let mut weights = [0u8; MOST_PACKED_WEIGHT_BYTES];
            let weights = packed
                .weight_bytes()
                .and_then(|bytes| weights.get_mut(..bytes))
                .ok_or(Stop::Failed)?;
            if !weights.is_empty() {
                feed.pay(SetupWork::Lzfse(LzfseWork::WeightsUnpacked {
                    weights: SYMBOLS,
                }))?;
            }
            feed.read_whole(weights)?;
            let header = packed.with_weights(weights).ok_or(Stop::Failed)?;
            matches_after(&header, bytes, feed)?
        }
        _ => return Err(Stop::Failed),
    })
}

fn matches_after(
    header: &BlockHeader,
    bytes: Box<BlockBytes>,
    feed: &mut Feed<'_>,
) -> Result<State, Stop> {
    let matches = CodedMatches::read(header, bytes, feed)?;
    Ok(State::Matches(Block::declaring(header.raw_bytes, matches)))
}
