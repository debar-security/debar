use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::bzip2_stream::{Bzip2, Event};
use crate::context::ModuleContext;
use crate::deflate_decoder::{DeflateDecoder, DeflateStop, StoredLengths, WindowLeft};
use crate::lzma_history::OutputSoFar;
use crate::module::{ModuleError, ObjectWindow};
use crate::nullsoft_installer::compression::Coding;
use crate::nullsoft_installer::lzma_block::{LzmaBlock, LzmaStart};
use crate::nullsoft_installer::packed::{MoreInput, Packed};
use crate::nullsoft_installer::read_ahead::ReadAhead;
use crate::object::Object;

pub const UNITS_TO_SET_A_DECODER_UP: u64 = 200;
const FEWEST_BYTES_LEFT_FOR_ANOTHER_FILE: u64 = 5;
pub const OUTPUT_AT_ONCE: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    WhereItSaysSo,
    InputUsedUp,
    Damaged,
}

pub struct BlockStream<'o> {
    decoder: Decoder<'o>,
    packed: Packed<'o>,
    window: ObjectWindow,
    work: WorkMeter,
    produced: u64,
    ended: Option<StreamEnd>,
    read_ahead: ReadAhead,
}

enum Decoder<'o> {
    Deflate(Box<DeflateDecoder>),
    Bzip2(Box<Bzip2<'o>>),
    Lzma(Box<LzmaBlock>),
    None,
}

pub struct AfterTheStream {
    pub window: Option<WindowLeft>,
    pub first_complement_at: Option<u64>,
}

fn inflating<'o>(
    stored_lengths: StoredLengths,
    window_left: &WindowLeft,
    work: &WorkMeter,
) -> Decoder<'o> {
    let decoder = DeflateDecoder::in_an_installer(stored_lengths, window_left, work.clone());
    Decoder::Deflate(Box::new(decoder))
}

impl<'o> BlockStream<'o> {
    pub fn starting(
        object: &Object<'o>,
        window: ObjectWindow,
        coding: Coding,
        window_left: &WindowLeft,
        context: &ModuleContext,
    ) -> Result<Self, ModuleError> {
        let work = object.work();
        work.charge_within_the_budget(UNITS_TO_SET_A_DECODER_UP)?;
        let pause_at = window
            .length
            .checked_sub(FEWEST_BYTES_LEFT_FOR_ANOTHER_FILE)
            .map(|before| window.offset.saturating_add(before));
        let mut packed = Packed::of(object.clone(), window, pause_at);
        let mut ended = None;
        let decoder = match coding {
            Coding::Deflate(stored_lengths) => inflating(stored_lengths, window_left, &work),
            Coding::Bzip2 => match object.window(window.offset, window.length) {
                Some(stream) => Decoder::Bzip2(Box::new(Bzip2::of_an_installer(stream))),
                None => Decoder::None,
            },
            Coding::Lzma(filtered) => match LzmaBlock::starting(&mut packed, filtered, context)? {
                LzmaStart::Started(block) => {
                    work.charge_setup_within_the_budget(SetupWork::LzmaModel {
                        literal_coders: block.literal_coders(),
                    })?;
                    Decoder::Lzma(block)
                }
                LzmaStart::CutShort => {
                    ended = Some(StreamEnd::InputUsedUp);
                    Decoder::None
                }
                LzmaStart::NotLzma => Decoder::None,
            },
        };
        if matches!(decoder, Decoder::None) {
            ended.get_or_insert(StreamEnd::Damaged);
        }
        Ok(Self {
            decoder,
            packed,
            window,
            work,
            produced: 0,
            ended,
            read_ahead: ReadAhead::of(coding),
        })
    }

    pub fn inflating_again(
        object: &Object<'o>,
        window: ObjectWindow,
        stored_lengths: StoredLengths,
    ) -> Self {
        let work = object.work();
        Self {
            decoder: inflating(stored_lengths, &WindowLeft::default(), &work),
            packed: Packed::of(object.clone(), window, None),
            window,
            work,
            produced: 0,
            ended: None,
            read_ahead: ReadAhead::of(Coding::Deflate(stored_lengths)),
        }
    }

    pub const fn ended(&self) -> Option<StreamEnd> {
        self.ended
    }

    pub const fn read_ahead(&self) -> &ReadAhead {
        &self.read_ahead
    }

    pub fn read(&self) -> ObjectWindow {
        let taken = match &self.decoder {
            Decoder::Bzip2(blocks) => blocks.bytes_taken(),
            Decoder::Deflate(_) | Decoder::Lzma(_) | Decoder::None => self.packed.taken(),
        };
        ObjectWindow {
            offset: self.window.offset,
            length: taken.min(self.window.length),
        }
    }

    pub fn first_complement_at(&self) -> Option<u64> {
        match &self.decoder {
            Decoder::Deflate(decoder) => decoder.first_complement_at(),
            Decoder::Bzip2(_) | Decoder::Lzma(_) | Decoder::None => None,
        }
    }

    pub fn finished(self) -> AfterTheStream {
        let first_complement_at = self.first_complement_at();
        AfterTheStream {
            window: match self.decoder {
                Decoder::Deflate(decoder) => Some(decoder.window_left()),
                Decoder::Bzip2(_) | Decoder::Lzma(_) | Decoder::None => None,
            },
            first_complement_at,
        }
    }

    pub fn pull(
        &mut self,
        fresh: &mut Vec<u8>,
        room: usize,
        kept: &dyn OutputSoFar,
    ) -> Result<(), ModuleError> {
        fresh.clear();
        while self.ended.is_none() && fresh.is_empty() {
            self.ended = match &mut self.decoder {
                Decoder::Deflate(_) => self.inflated(fresh, room)?,
                Decoder::Bzip2(_) => self.unsorted(fresh, room)?,
                Decoder::Lzma(_) => self.lzma_decoded(fresh, room, kept)?,
                Decoder::None => Some(StreamEnd::Damaged),
            };
            let made = fresh.as_slice().length();
            self.work
                .charge_bytes_within_the_budget(ByteWork::Decoded, made)?;
            self.produced = self.produced.saturating_add(made);
        }
        Ok(())
    }

    fn inflated(
        &mut self,
        fresh: &mut Vec<u8>,
        room: usize,
    ) -> Result<Option<StreamEnd>, ModuleError> {
        let Decoder::Deflate(decoder) = &mut self.decoder else {
            return Ok(Some(StreamEnd::Damaged));
        };
        let step = decoder.decode(self.packed.unread(), fresh, room);
        self.packed.take(step.used);
        Ok(match step.stop {
            DeflateStop::OutputFull => None,
            DeflateStop::StreamEnd => Some(StreamEnd::WhereItSaysSo),
            DeflateStop::Corrupt | DeflateStop::NeedsADictionary => Some(StreamEnd::Damaged),
            DeflateStop::WorkSpent => return Err(InputError::WorkSpent.into()),
            DeflateStop::InputShort => match self.packed.more()? {
                MoreInput::Came => None,
                MoreInput::NoneLeft => Some(StreamEnd::InputUsedUp),
                MoreInput::PausedBefore => {
                    let produced = self.produced.saturating_add(fresh.as_slice().length());
                    let one_more = u64::from(decoder.stands_in_a_stored_block());
                    self.read_ahead.needs_the_last_bytes_at(
                        produced.saturating_add(one_more),
                        decoder.last_coded_block_ended_at(),
                    );
                    None
                }
            },
        })
    }

    fn unsorted(
        &mut self,
        fresh: &mut Vec<u8>,
        room: usize,
    ) -> Result<Option<StreamEnd>, ModuleError> {
        let Decoder::Bzip2(blocks) = &mut self.decoder else {
            return Ok(Some(StreamEnd::Damaged));
        };
        if !blocks.is_emitting() {
            return Ok(match blocks.next_event()? {
                Event::BlockDecoded => {
                    let read = blocks.last_block().ends_at_bit.div_ceil(8);
                    let left = self.window.length.saturating_sub(read);
                    if left < FEWEST_BYTES_LEFT_FOR_ANOTHER_FILE {
                        self.read_ahead
                            .needs_the_last_bytes_at(self.produced, self.produced);
                    }
                    None
                }
                Event::StreamEnded => Some(StreamEnd::WhereItSaysSo),
                Event::InputEnded => Some(StreamEnd::InputUsedUp),
                Event::Failed => Some(StreamEnd::Damaged),
            });
        }
        fresh.resize(room, 0);
        let written = blocks.emit(fresh);
        fresh.truncate(written);
        if blocks.block_emitted() {
            blocks.close_block();
        }
        Ok(None)
    }

    fn lzma_decoded(
        &mut self,
        fresh: &mut Vec<u8>,
        room: usize,
        kept: &dyn OutputSoFar,
    ) -> Result<Option<StreamEnd>, ModuleError> {
        let Decoder::Lzma(block) = &mut self.decoder else {
            return Ok(Some(StreamEnd::Damaged));
        };
        let ended = block.decode(&mut self.packed, fresh, room, kept, &self.work)?;
        if let Some(at) = block.needed_the_last_bytes_at() {
            self.read_ahead.needs_the_last_bytes_at(at, at);
        }
        Ok(ended)
    }
}
