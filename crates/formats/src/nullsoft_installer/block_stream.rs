use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::bzip2_stream::{Bzip2, Event};
use crate::context::ModuleContext;
use crate::deflate_decoder::{
    DeflateDecoder, DeflatePlace, DeflateStop, EndOfAnInstallersData, StoredLengths, WindowLeft,
};
use crate::lzma_history::OutputSoFar;
use crate::module::{ModuleError, ObjectWindow};
use crate::nullsoft_installer::compression::Coding;
use crate::nullsoft_installer::lzma_block::{LzmaBlock, LzmaStart};
use crate::nullsoft_installer::packed::{MoreInput, Packed};
use crate::nullsoft_installer::read_ahead::ReadAhead;
use crate::nullsoft_installer::the_references_end::{
    FileRead, KeptOfAFile, TheReferencesEnd, last_piece_before,
};
use crate::object::Object;

pub const UNITS_TO_SET_A_DECODER_UP: u64 = 200;
const FEWEST_BYTES_LEFT_FOR_ANOTHER_FILE: u64 = 5;
pub const OUTPUT_AT_ONCE: usize = 16 * 1024;
const BYTES_LEFT_WHEN_EACH_SYMBOL_IS_A_PASS: u64 = 20;
const SMALLEST_DICTIONARY: u64 = 4096;
const DICTIONARY_BEHIND_A_BYTE: u64 = 1;
pub const MOST_BYTES_AN_INFLATING_DECODER_HOLDS: u64 = 128 * 1024;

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
    coding: Coding,
    work: WorkMeter,
    produced: u64,
    ended: Option<StreamEnd>,
    read_ahead: ReadAhead,
    the_references_end: Option<TheReferencesEnd>,
}

pub struct InflatingPlace {
    decoder: Box<DeflatePlace>,
    taken: u64,
    produced: u64,
}

impl InflatingPlace {
    pub const fn made_before_it(&self) -> u64 {
        self.produced
    }
}

enum Decoder<'o> {
    Deflate(Box<DeflateDecoder>),
    Bzip2(Box<Bzip2<'o>>),
    Lzma(Box<LzmaBlock>),
    LetGo(WhatItRead),
    None,
}

#[derive(Clone, Copy)]
struct WhatItRead {
    bytes: u64,
    first_complement_at: Option<u64>,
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
            Coding::Lzma(filtered) => {
                match LzmaBlock::starting(&mut packed, filtered, context, &work)? {
                    LzmaStart::Started(block) => Decoder::Lzma(block),
                    LzmaStart::CutShort => {
                        ended = Some(StreamEnd::InputUsedUp);
                        Decoder::None
                    }
                    LzmaStart::NotLzma => Decoder::None,
                }
            }
        };
        if matches!(decoder, Decoder::None) {
            ended.get_or_insert(StreamEnd::Damaged);
        }
        Ok(Self {
            decoder,
            packed,
            window,
            coding,
            work,
            produced: 0,
            ended,
            read_ahead: ReadAhead::of(coding),
            the_references_end: None,
        })
    }

    pub fn inflating_again(
        object: &Object<'o>,
        window: ObjectWindow,
        stored_lengths: StoredLengths,
        from: Option<&InflatingPlace>,
    ) -> Self {
        let work = object.work();
        let coding = Coding::Deflate(stored_lengths);
        let (decoder, taken, produced) = match from {
            Some(place) => {
                let decoder = Decoder::Deflate(Box::new(place.decoder.gone_on_from()));
                (decoder, place.taken, place.produced)
            }
            None => (
                inflating(stored_lengths, &WindowLeft::default(), &work),
                0,
                0,
            ),
        };
        Self {
            decoder,
            packed: Packed::going_on_behind(object.clone(), window, taken),
            window,
            coding,
            work,
            produced,
            ended: None,
            read_ahead: ReadAhead::of(coding),
            the_references_end: None,
        }
    }

    pub const fn produced(&self) -> u64 {
        self.produced
    }

    pub fn bytes_a_place_holds(&self) -> u64 {
        match &self.decoder {
            Decoder::Deflate(decoder) => decoder.bytes_a_place_holds(),
            Decoder::Bzip2(_) | Decoder::Lzma(_) | Decoder::LetGo(_) | Decoder::None => 0,
        }
    }

    pub fn inflating_place(&self) -> Option<InflatingPlace> {
        match &self.decoder {
            Decoder::Deflate(decoder) => Some(InflatingPlace {
                decoder: Box::new(decoder.place()),
                taken: self.packed.taken(),
                produced: self.produced,
            }),
            Decoder::Bzip2(_) | Decoder::Lzma(_) | Decoder::LetGo(_) | Decoder::None => None,
        }
    }

    pub const fn ended(&self) -> Option<StreamEnd> {
        self.ended
    }

    pub const fn read_ahead(&self) -> &ReadAhead {
        &self.read_ahead
    }

    pub fn the_references_end(&self) -> Option<TheReferencesEnd> {
        match &self.decoder {
            Decoder::Deflate(decoder) => decoder.end_in_an_installer().map(|end| match end {
                EndOfAnInstallersData::RunsDry { at } => TheReferencesEnd::KeepsAllBefore { at },
                EndOfAnInstallersData::IsRefused { at, after_a_block } => {
                    TheReferencesEnd::LosesWhatItsWindowHolds { at, after_a_block }
                }
            }),
            Decoder::Bzip2(_) | Decoder::Lzma(_) | Decoder::LetGo(_) | Decoder::None => {
                self.the_references_end
            }
        }
    }

    pub fn kept_by_the_reference(
        &self,
        file: FileRead,
        kept: &dyn OutputSoFar,
        context: &ModuleContext,
    ) -> Result<KeptOfAFile, ModuleError> {
        match self.the_references_end() {
            None => Ok(KeptOfAFile::Whole),
            Some(end) => end.kept_of(file, |starts, at| {
                self.last_pass_began(starts, at, kept, context)
            }),
        }
    }

    fn last_pass_began(
        &self,
        file_starts: u64,
        at: u64,
        kept: &dyn OutputSoFar,
        context: &ModuleContext,
    ) -> Result<u64, ModuleError> {
        let mut dictionary = [0; 4];
        let written_at = self.window.offset.saturating_add(DICTIONARY_BEHIND_A_BYTE);
        self.packed.object().read_at(written_at, &mut dictionary)?;
        let dictionary = u64::from(u32::from_le_bytes(dictionary)).max(SMALLEST_DICTIONARY);
        let into_the_dictionary = at.checked_rem(dictionary).unwrap_or(0);
        let boundary =
            last_piece_before(file_starts, at).max(at.saturating_sub(into_the_dictionary));
        let before_the_last_passes = self
            .window
            .length
            .saturating_sub(BYTES_LEFT_WHEN_EACH_SYMBOL_IS_A_PASS);
        let window = ObjectWindow {
            offset: self.window.offset,
            length: before_the_last_passes,
        };
        let window_left = WindowLeft::default();
        let object = self.packed.object();
        let mut again = Self::starting(object, window, self.coding, &window_left, context)?;
        again.pull_exactly(boundary, kept)?;
        let began = match &again.decoder {
            Decoder::Lzma(block) => boundary.saturating_add(block.bytes_left_of_a_copy()),
            Decoder::Deflate(_) | Decoder::Bzip2(_) | Decoder::LetGo(_) | Decoder::None => boundary,
        };
        again.pull_exactly(at, kept)?;
        let is_before_the_last_passes = again.produced >= at
            && match &again.decoder {
                Decoder::Lzma(block) => {
                    block.taken_up_to_its_last_symbol(&again.packed) < before_the_last_passes
                }
                Decoder::Deflate(_) | Decoder::Bzip2(_) | Decoder::LetGo(_) | Decoder::None => {
                    false
                }
            };
        Ok(if is_before_the_last_passes { began } else { at })
    }

    fn pull_exactly(&mut self, until: u64, kept: &dyn OutputSoFar) -> Result<(), ModuleError> {
        let mut fresh = Vec::new();
        while self.ended.is_none() && self.produced < until {
            let left = usize::try_from(until.saturating_sub(self.produced)).unwrap_or(usize::MAX);
            self.pull(&mut fresh, left.min(OUTPUT_AT_ONCE), kept)?;
        }
        Ok(())
    }

    pub fn read(&self) -> ObjectWindow {
        let taken = match &self.decoder {
            Decoder::Bzip2(blocks) => blocks.bytes_taken(),
            Decoder::LetGo(read) => read.bytes,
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
            Decoder::LetGo(read) => read.first_complement_at,
            Decoder::Bzip2(_) | Decoder::Lzma(_) | Decoder::None => None,
        }
    }

    pub fn window_left(self) -> Option<WindowLeft> {
        match self.decoder {
            Decoder::Deflate(decoder) => Some(decoder.window_left()),
            Decoder::Bzip2(_) | Decoder::Lzma(_) | Decoder::LetGo(_) | Decoder::None => None,
        }
    }

    pub fn bytes_held(&self) -> u64 {
        match &self.decoder {
            Decoder::Deflate(_) => MOST_BYTES_AN_INFLATING_DECODER_HOLDS,
            Decoder::Bzip2(blocks) => blocks.bytes_held(),
            Decoder::Lzma(block) => block.bytes_held().saturating_add(self.packed.bytes_held()),
            Decoder::LetGo(_) | Decoder::None => 0,
        }
    }

    pub fn let_its_decoder_go(&mut self) {
        self.the_references_end = self.the_references_end();
        self.decoder = Decoder::LetGo(WhatItRead {
            bytes: self.read().length,
            first_complement_at: self.first_complement_at(),
        });
        self.packed.let_what_it_read_go();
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
                Decoder::LetGo(_) | Decoder::None => Some(StreamEnd::Damaged),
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
                MoreInput::NoneLeft if decoder.goes_on_without_looking_ahead() => None,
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
                    if blocks.last_block().states_more_selectors_than_fit {
                        self.the_references_end
                            .get_or_insert(TheReferencesEnd::KeepsAllBefore { at: self.produced });
                    }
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
            if blocks.a_count_was_missing() {
                let at = self.produced.saturating_add(fresh.as_slice().length());
                self.the_references_end
                    .get_or_insert(TheReferencesEnd::LosesThePieceItEndsIn { at });
            }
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
        if block.is_refused() {
            let at = self.produced.saturating_add(fresh.as_slice().length());
            self.the_references_end = Some(TheReferencesEnd::LosesItsLastPass { at });
        }
        if let Some(at) = block.needed_the_last_bytes_at() {
            self.read_ahead.needs_the_last_bytes_at(at, at);
        }
        Ok(ended)
    }
}
