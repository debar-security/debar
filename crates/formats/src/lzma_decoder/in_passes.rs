use debar_matching::WorkMeter;

use super::{
    LONGEST_MATCH, LONGEST_SYMBOL_INPUT, LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop,
    RANGE_CODER_START_BYTES, Symbol,
};
use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::fed_by_pieces::{Answered, FedByPieces, NotDecoded, Went};
use crate::lzma_range_coder::{BitCoder, LEARNS};

const MADE_TOGETHER: u64 = 4_096;
const ROOM_MADE_AHEAD: usize = 4_096 + LONGEST_MATCH;
const HELD_BESIDE_THE_MODEL: u64 = 20_480;
const _: () = assert!(
    size_of::<LzmaInPasses>() + 2 * (4_096 + LONGEST_SYMBOL_INPUT) + 2 * ROOM_MADE_AHEAD <= 20_480
);

pub struct LzmaInPasses {
    decoder: LzmaDecoder,
    unread: Vec<u8>,
    dropped: usize,
    read_to: usize,
    waits_for_the_rest_of_a_symbol: bool,
    window_begun_at: u64,
    finished: bool,
    size_left: Option<u64>,
    call: Call,
    pass: Option<Pass>,
    stands_up_to: u64,
    handed_up_to: u64,
    answered: Option<Answered<LzmaAnswer>>,
    across_the_wrap: Vec<u8>,
    _model: HistoryCharged,
}

#[derive(Clone, Copy, Default)]
struct Call {
    began_at: u64,
    goal: u64,
    ends_at_the_goal: bool,
    cut_before_it: usize,
}

#[derive(Clone, Copy)]
struct Pass {
    is_one_symbol: bool,
    began_with_taken: usize,
    stands_up_to: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzmaAnswer {
    GoesOn,
    IsDamaged,
    Ended,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Paused {
    ForInput,
    ToHandOver,
    Damaged,
    OutOfHistory,
    CallAnswered,
}

impl LzmaInPasses {
    pub fn bytes_held_at_first(properties: LzmaProperties) -> u64 {
        properties
            .probability_bytes()
            .saturating_add(HELD_BESIDE_THE_MODEL)
    }

    pub fn new(
        properties: LzmaProperties,
        size: Option<u64>,
        history: DecoderMemory,
        work: &WorkMeter,
    ) -> Result<Self, NotDecoded> {
        let model = history
            .charged(properties.probability_bytes())
            .map_err(|_| NotDecoded::OutOfMemory)?;
        let bounds = LzmaBounds {
            most_output: u64::MAX,
            history,
        };
        let mut decoder = LzmaDecoder::new(properties, bounds, work.clone())
            .map_err(|_| NotDecoded::OutOfMemory)?;
        decoder.history.grow_by_no_less_than(ROOM_MADE_AHEAD);
        Ok(Self {
            decoder,
            unread: Vec::new(),
            dropped: 0,
            read_to: 0,
            waits_for_the_rest_of_a_symbol: false,
            window_begun_at: 0,
            finished: false,
            size_left: size,
            call: Call::default(),
            pass: None,
            stands_up_to: 0,
            handed_up_to: 0,
            answered: None,
            across_the_wrap: Vec::new(),
            _model: model,
        })
    }
}

impl FedByPieces for LzmaInPasses {
    type Answer = LzmaAnswer;

    fn begin_a_call(&mut self, room: u32, work: &WorkMeter) {
        self.decoder.tally.charge_from_now_on(work.clone());
        let room = u64::from(room);
        let up_to = self.size_left.filter(|size| room > *size);
        self.call = Call {
            began_at: self.decoder.produced,
            goal: self.decoder.produced.saturating_add(up_to.unwrap_or(room)),
            ends_at_the_goal: up_to.is_some(),
            cut_before_it: self.unread.len(),
        };
        self.window_begun_at = self.decoder.produced;
    }

    fn take_in(&mut self, piece: &[u8]) {
        self.unread.drain(..self.read_to.min(self.unread.len()));
        self.dropped = self.dropped.saturating_add(self.read_to);
        self.read_to = 0;
        self.unread.extend_from_slice(piece);
    }

    fn bytes_to_grow_by(&self) -> u64 {
        self.decoder.history.bytes_to_grow_by(ROOM_MADE_AHEAD)
    }

    fn grow(&mut self) -> Result<(), NotDecoded> {
        self.decoder
            .history
            .grow_ahead(ROOM_MADE_AHEAD)
            .map_err(|_| NotDecoded::OutOfMemory)
    }

    fn go_on(
        &mut self,
        follows: u32,
        output: &mut Vec<u8>,
    ) -> Result<Went<LzmaAnswer>, NotDecoded> {
        if self.hands_over_a_piece(output) {
            return Ok(Went::HandsOver);
        }
        if let Some(answered) = self.answered.take() {
            return Ok(Went::Answers(answered));
        }
        if self.is_out_of_history() {
            return Err(NotDecoded::OutOfMemory);
        }
        let follows = usize::try_from(follows).unwrap_or(usize::MAX);
        let mut across_the_wrap = std::mem::take(&mut self.across_the_wrap);
        let paused = self.up_to_a_pause(follows, &mut across_the_wrap);
        across_the_wrap.clear();
        self.across_the_wrap = across_the_wrap;
        self.decoder.history.count_as_handed_over();
        self.decoder.tally_the_steps_since_the_last()?;
        match paused {
            Paused::ForInput | Paused::ToHandOver => {}
            Paused::OutOfHistory => return Err(NotDecoded::OutOfMemory),
            Paused::Damaged => {
                self.stands_up_to = self
                    .pass
                    .map_or(self.decoder.produced, |pass| pass.stands_up_to);
                self.answered = Some(self.answer(LzmaAnswer::IsDamaged));
            }
            Paused::CallAnswered => {
                let made = self.decoder.produced.saturating_sub(self.call.began_at);
                self.size_left = self.size_left.map(|size| size.saturating_sub(made));
                self.answered = Some(self.answer(if self.finished || self.size_left == Some(0) {
                    LzmaAnswer::Ended
                } else {
                    LzmaAnswer::GoesOn
                }));
            }
        }
        self.hands_over_a_piece(output);
        if self.handed_up_to < self.stands_up_to {
            return Ok(Went::HandsOver);
        }
        if let Some(answered) = self.answered.take() {
            return Ok(Went::Answers(answered));
        }
        Ok(match paused {
            Paused::ForInput => Went::WantsInput,
            _ => Went::HandsOver,
        })
    }
}

impl LzmaInPasses {
    fn is_out_of_history(&self) -> bool {
        let reach = u64::try_from(self.decoder.history.reach()).unwrap_or(u64::MAX);
        let ahead = u64::try_from(ROOM_MADE_AHEAD).unwrap_or(u64::MAX);
        reach < self.decoder.checked_dictionary()
            && self.decoder.produced.saturating_add(ahead) > reach
    }

    fn hands_over_a_piece(&mut self, output: &mut Vec<u8>) -> bool {
        let left = self.stands_up_to.saturating_sub(self.handed_up_to);
        let handed = self
            .decoder
            .history
            .made_at(self.handed_up_to, left.min(MADE_TOGETHER));
        output.extend_from_slice(handed);
        let length = u64::try_from(handed.len()).unwrap_or(u64::MAX);
        self.handed_up_to = self.handed_up_to.saturating_add(length);
        length > 0
    }

    fn answer(&mut self, answer: LzmaAnswer) -> Answered<LzmaAnswer> {
        self.decoder.tally.settle();
        let cut_before_it = self.call.cut_before_it.saturating_sub(self.dropped);
        if !self.waits_for_the_rest_of_a_symbol {
            self.unread.truncate(cut_before_it.max(self.read_to));
        }
        let taken = match self.pass.take() {
            Some(pass) => pass.began_with_taken,
            None if self.waits_for_the_rest_of_a_symbol => {
                self.dropped.saturating_add(self.unread.len())
            }
            None => self.taken(),
        };
        self.unread.drain(..self.read_to.min(self.unread.len()));
        (self.dropped, self.read_to) = (0, 0);
        self.waits_for_the_rest_of_a_symbol = false;
        let used = taken.saturating_sub(self.call.cut_before_it);
        let made = self.stands_up_to.saturating_sub(self.call.began_at);
        Answered {
            answer,
            used: u32::try_from(used).unwrap_or(u32::MAX),
            made: u32::try_from(made).unwrap_or(u32::MAX),
        }
    }

    fn taken(&self) -> usize {
        self.dropped.saturating_add(self.read_to)
    }

    fn still_unread(&self) -> usize {
        self.unread.len().saturating_sub(self.read_to)
    }

    fn up_to_a_pause(&mut self, follows: usize, output: &mut Vec<u8>) -> Paused {
        let hands_over_at = self.decoder.produced.saturating_add(MADE_TOGETHER);
        loop {
            let window_ends_at = self.window_ends_at();
            if let Some(pass) = self.pass {
                match self.pass_on(pass, window_ends_at, hands_over_at, follows, output) {
                    Ok(()) => {
                        self.pass = None;
                        self.stands_up_to = self.decoder.produced;
                    }
                    Err(paused) => return paused,
                }
            } else {
                match self.between_passes(window_ends_at, follows, output) {
                    Ok(pass) => self.pass = pass,
                    Err(paused) => return paused,
                }
            }
            let produced = self.decoder.produced;
            let is_at_the_wrap = produced > self.handed_up_to
                && produced.is_multiple_of(self.decoder.checked_dictionary());
            if produced >= hands_over_at || is_at_the_wrap {
                return Paused::ToHandOver;
            }
        }
    }

    fn window_ends_at(&self) -> u64 {
        let dictionary = self.decoder.checked_dictionary();
        let whole = self
            .window_begun_at
            .checked_div(dictionary)
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_mul(dictionary);
        whole.min(self.call.goal)
    }

    fn between_passes(
        &mut self,
        window_ends_at: u64,
        follows: usize,
        output: &mut Vec<u8>,
    ) -> Result<Option<Pass>, Paused> {
        if self.decoder.copy_left.is_some() && self.decoder.produced < window_ends_at {
            self.copied_up_to(window_ends_at, output)?;
            self.stands_up_to = self.decoder.produced;
        }
        if self.finished {
            return Err(if self.decoder.code == 0 {
                Paused::CallAnswered
            } else {
                Paused::Damaged
            });
        }
        if !self.decoder.started {
            self.coder_started(follows)?;
        }
        let at_the_end_of_the_window = self.decoder.produced >= window_ends_at;
        if at_the_end_of_the_window {
            let is_the_streams_end = self.call.ends_at_the_goal && window_ends_at == self.call.goal;
            let is_clean = self.decoder.copy_left.is_none() && self.decoder.code == 0;
            if is_clean || !is_the_streams_end {
                if self.decoder.produced >= self.call.goal {
                    return Err(Paused::CallAnswered);
                }
                self.window_begun_at = window_ends_at;
                return Ok(None);
            }
            if self.decoder.copy_left.is_some() {
                return Err(Paused::Damaged);
            }
        }
        let is_short = self.still_unread().saturating_add(follows) < LONGEST_SYMBOL_INPUT;
        if self.still_unread() < LONGEST_SYMBOL_INPUT && follows > 0 {
            return Err(Paused::ForInput);
        }
        if is_short || at_the_end_of_the_window {
            self.decoder.untallied.looks_ahead =
                self.decoder.untallied.looks_ahead.saturating_add(1);
            let unread = self.unread.get(self.read_to..).unwrap_or_default();
            match self.decoder.symbol_that_fits(unread) {
                Some(Symbol::Match { .. } | Symbol::EndMarker) => {}
                Some(_) if at_the_end_of_the_window => return Err(Paused::Damaged),
                Some(_) => {}
                None if self.decoder.literal_lacking_its_match_byte.take().is_some() => {
                    return Err(Paused::OutOfHistory);
                }
                None => {
                    self.waits_for_the_rest_of_a_symbol = true;
                    return Err(Paused::CallAnswered);
                }
            }
        }
        let was_cut_before_this_call = self.taken() < self.call.cut_before_it;
        Ok(Some(Pass {
            is_one_symbol: is_short || at_the_end_of_the_window || was_cut_before_this_call,
            began_with_taken: self.taken(),
            stands_up_to: self.decoder.produced,
        }))
    }

    fn coder_started(&mut self, follows: usize) -> Result<(), Paused> {
        let unread = self.unread.get(self.read_to..).unwrap_or_default();
        let Some(&[first, c0, c1, c2, c3]) = unread.first_chunk::<RANGE_CODER_START_BYTES>() else {
            if follows > 0 {
                return Err(Paused::ForInput);
            }
            self.waits_for_the_rest_of_a_symbol = true;
            return Err(Paused::CallAnswered);
        };
        self.read_to = self.read_to.saturating_add(RANGE_CODER_START_BYTES);
        if first != 0 {
            return Err(Paused::Damaged);
        }
        self.decoder.code = u32::from_be_bytes([c0, c1, c2, c3]);
        self.decoder.started = true;
        Ok(())
    }

    fn copied_up_to(&mut self, end: u64, output: &mut Vec<u8>) -> Result<(), Paused> {
        match self.decoder.copy(output, end) {
            Some(LzmaStop::HistoryOutgrown) => Err(Paused::OutOfHistory),
            Some(_) | None => Ok(()),
        }
    }

    fn pass_on(
        &mut self,
        pass: Pass,
        window_ends_at: u64,
        hands_over_at: u64,
        follows: usize,
        output: &mut Vec<u8>,
    ) -> Result<(), Paused> {
        let unread = std::mem::take(&mut self.unread);
        let mut coder = BitCoder::<LEARNS>::new(
            self.decoder.range,
            self.decoder.code,
            unread.get(self.read_to..).unwrap_or_default(),
        );
        let went = self.symbols_of(
            pass,
            &mut coder,
            window_ends_at,
            hands_over_at,
            follows,
            output,
        );
        let (range, code, read) = coder.finish();
        self.decoder.range = range;
        self.decoder.code = code;
        self.read_to = self.read_to.saturating_add(read);
        self.unread = unread;
        went
    }

    fn symbols_of(
        &mut self,
        pass: Pass,
        coder: &mut BitCoder<'_, LEARNS>,
        window_ends_at: u64,
        hands_over_at: u64,
        follows: usize,
        output: &mut Vec<u8>,
    ) -> Result<(), Paused> {
        let dictionary = self.decoder.checked_dictionary();
        loop {
            let Some(symbol) = self.decoder.read_symbol(coder) else {
                return Err(Paused::OutOfHistory);
            };
            let began_at = self.decoder.produced;
            if symbol == Symbol::EndMarker {
                self.finished = true;
                coder.normalised_after_the_symbol();
                return Ok(());
            }
            let is_a_literal = matches!(symbol, Symbol::Literal(_));
            if !is_a_literal && began_at >= window_ends_at {
                return Err(Paused::Damaged);
            }
            match self.decoder.apply(symbol, output) {
                None => {}
                Some(LzmaStop::HistoryOutgrown) => return Err(Paused::OutOfHistory),
                Some(_) => return Err(Paused::Damaged),
            }
            if !is_a_literal {
                self.copied_up_to(window_ends_at, output)?;
            }
            let produced = self.decoder.produced;
            if (began_at..produced).contains(&dictionary.saturating_sub(1)) {
                self.pass = Some(Pass {
                    stands_up_to: produced,
                    ..self.pass.unwrap_or(pass)
                });
            }
            let left = coder.unread().saturating_add(follows);
            coder.normalised_after_the_symbol();
            if pass.is_one_symbol || produced >= window_ends_at || left <= LONGEST_SYMBOL_INPUT {
                return Ok(());
            }
            if coder.unread() < LONGEST_SYMBOL_INPUT && follows > 0 {
                return Err(Paused::ForInput);
            }
            if produced >= hands_over_at {
                return Err(Paused::ToHandOver);
            }
        }
    }
}
