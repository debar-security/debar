use debar_platform::input::InputError;

use crate::pdf::document_flags::{DocumentFlag, DocumentFlags};
use crate::pdf::filters::{Capacity, Decoder, EndOfTheData, PastTheMark, StageOutcome, step_full};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inflation {
    WantsInput,
    Producing,
    Ended,
    Broken,
    AtAnUnknownCode,
    Damaged,
    WorkSpent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RanOut {
    InsideItsData,
    WhereMoreDataMayFollow,
    AfterItsLastData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Whole,
    Broken,
    Damaged,
}

pub trait Inflater {
    fn restart(&mut self);

    fn inflate(&mut self, input: &[u8], output: &mut Vec<u8>) -> (usize, Inflation);

    fn ran_out(&mut self) -> RanOut;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstReturn {
    PassedOver,
    Decoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoneReturn {
    KeptAsDecoded,
    LeftUntouched,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndWithoutOutput {
    ReadAgainFromTheNextLine,
    TakenAsEmptyData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhatFollowsTheMark {
    IsNoPartOfTheData,
    IsLeftUndecoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Given {
    WhiteSpaceSoFar,
    WhiteSpaceAlone,
    MoreThanWhiteSpace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    First,
    Second,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstAttemptWithoutOutput {
    NotSeen,
    NotDamaged,
    Damaged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecondLine {
    NoLineEndYet,
    AfterALineEnd,
    StartsAt(u64),
}

enum NextLine {
    StartsAt(usize),
    NotReached { after_a_line_end: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Start,
    Decoding(Attempt),
    FindingTheNextLine { after_a_line_end: bool },
}

pub struct FirstAttempt<I> {
    inflater: I,
    lone_return: LoneReturn,
    first_return: FirstReturn,
    end_without_output: EndWithoutOutput,
    phase: Phase,
    consumed: u64,
    second_line: SecondLine,
    read_again_from: Option<u64>,
    earlier_attempt: FirstAttemptWithoutOutput,
    produced: u64,
    capacity: Capacity,
    finished: Option<StageOutcome>,
    cut_short_by_damage: bool,
    damage_met: DocumentFlags,
    ends: EndOfTheData,
    given: Given,
    first_line_blank: bool,
    second_attempt_from: Option<u64>,
    what_follows_the_mark: WhatFollowsTheMark,
    past_the_mark: Option<PastTheMark>,
    first_return_passed_over: bool,
}

const fn is_white_space(byte: u8) -> bool {
    matches!(byte, b'\0' | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

impl<I: Inflater> FirstAttempt<I> {
    pub fn new(inflater: I, lone_return: LoneReturn, limit: Option<u64>) -> Self {
        Self {
            inflater,
            lone_return,
            first_return: FirstReturn::PassedOver,
            end_without_output: EndWithoutOutput::ReadAgainFromTheNextLine,
            phase: Phase::Start,
            consumed: 0,
            second_line: SecondLine::NoLineEndYet,
            read_again_from: None,
            earlier_attempt: FirstAttemptWithoutOutput::NotSeen,
            produced: 0,
            capacity: Capacity::new(limit),
            finished: None,
            cut_short_by_damage: false,
            damage_met: DocumentFlags::default(),
            ends: EndOfTheData::WhereTheInputEnds,
            given: Given::WhiteSpaceSoFar,
            first_line_blank: true,
            second_attempt_from: None,
            what_follows_the_mark: WhatFollowsTheMark::IsNoPartOfTheData,
            past_the_mark: None,
            first_return_passed_over: false,
        }
    }

    pub const fn leaving_what_follows_the_mark(mut self) -> Self {
        self.what_follows_the_mark = WhatFollowsTheMark::IsLeftUndecoded;
        self
    }

    fn reads_past_the_mark(&mut self, rest: &[u8], last: bool) {
        let outcome = self.finished.unwrap_or(StageOutcome::Decoded);
        let past_the_mark = self
            .past_the_mark
            .get_or_insert(PastTheMark::of_data_that_was(outcome));
        past_the_mark.reads(rest, last);
        self.ends = past_the_mark.ends();
        self.finished = past_the_mark.finished();
    }

    pub const fn decoding_a_first_return(mut self) -> Self {
        self.first_return = FirstReturn::Decoded;
        self
    }

    pub const fn taking_empty_data(mut self) -> Self {
        self.end_without_output = EndWithoutOutput::TakenAsEmptyData;
        self
    }

    fn start(&mut self, input: &[u8], last: bool, output: &mut Vec<u8>) -> Option<usize> {
        let Some(first) = input.first().copied() else {
            if last {
                self.damage_met.set(DocumentFlag::CompressedDataStartsLate);
                self.finished = Some(StageOutcome::Failed);
            }
            return Some(0);
        };
        if first != b'\r' || self.first_return == FirstReturn::Decoded {
            self.phase = Phase::Decoding(Attempt::First);
            return None;
        }
        if input.len() == 1 {
            if !last {
                return Some(0);
            }
            self.damage_met.set(DocumentFlag::StreamStartsWithAReturn);
            self.finished = Some(match self.lone_return {
                LoneReturn::KeptAsDecoded => {
                    output.push(b'\r');
                    StageOutcome::Decoded
                }
                LoneReturn::LeftUntouched => StageOutcome::Untouched,
            });
            return Some(1);
        }
        self.damage_met.set(DocumentFlag::StreamStartsWithAReturn);
        self.phase = Phase::Decoding(Attempt::First);
        None
    }

    fn look_for_the_second_line(&mut self, first_attempt_read: &[u8], read_from: u64) {
        if self.produced > 0 {
            return;
        }
        let after_a_line_end = match self.second_line {
            SecondLine::StartsAt(_) => return,
            SecondLine::NoLineEndYet => false,
            SecondLine::AfterALineEnd => true,
        };
        self.second_line = match self.next_line_in(first_attempt_read, after_a_line_end) {
            NextLine::StartsAt(at) => SecondLine::StartsAt(
                read_from.saturating_add(u64::try_from(at).unwrap_or(u64::MAX)),
            ),
            NextLine::NotReached {
                after_a_line_end: true,
            } => SecondLine::AfterALineEnd,
            NextLine::NotReached {
                after_a_line_end: false,
            } => SecondLine::NoLineEndYet,
        };
    }

    fn next_line_in(&mut self, bytes: &[u8], after_a_line_end: bool) -> NextLine {
        let first_line_ends_at = if after_a_line_end {
            0
        } else {
            let line_end = memchr::memchr2(b'\n', b'\r', bytes);
            let first_line = bytes.get(..line_end.unwrap_or(bytes.len()));
            self.first_line_blank = self.first_line_blank
                && first_line
                    .unwrap_or_default()
                    .iter()
                    .copied()
                    .all(is_white_space);
            let Some(line_end) = line_end else {
                return NextLine::NotReached { after_a_line_end };
            };
            line_end
        };
        bytes
            .iter()
            .enumerate()
            .skip(first_line_ends_at)
            .find(|(_, byte)| !matches!(byte, b'\n' | b'\r'))
            .map_or(
                NextLine::NotReached {
                    after_a_line_end: true,
                },
                |(at, _)| NextLine::StartsAt(at),
            )
    }

    fn ended(&mut self, attempt: Attempt, ending: Ending) {
        let is_empty_data = ending == Ending::Whole
            && self.end_without_output == EndWithoutOutput::TakenAsEmptyData;
        if self.produced == 0 && attempt == Attempt::First && !is_empty_data {
            self.damage_met.set(DocumentFlag::CompressedDataStartsLate);
            self.earlier_attempt = match ending {
                Ending::Whole | Ending::Broken => FirstAttemptWithoutOutput::NotDamaged,
                Ending::Damaged => FirstAttemptWithoutOutput::Damaged,
            };
            self.retry();
            return;
        }
        if self.produced > 0 && ending != Ending::Whole {
            self.damage_met.set(DocumentFlag::CompressedDataDamaged);
        }
        let outcome = match ending {
            Ending::Broken | Ending::Damaged if self.produced == 0 => StageOutcome::Failed,
            Ending::Whole | Ending::Broken | Ending::Damaged => StageOutcome::Decoded,
        };
        self.finish(outcome, ending == Ending::Damaged);
    }

    fn finish(&mut self, outcome: StageOutcome, met_damage: bool) {
        let holds_no_data = self.given == Given::WhiteSpaceAlone
            && self.produced == 0
            && self.end_without_output == EndWithoutOutput::TakenAsEmptyData;
        self.finished = Some(if holds_no_data {
            StageOutcome::Decoded
        } else {
            outcome
        });
        self.cut_short_by_damage = self.given == Given::MoreThanWhiteSpace
            && match self.earlier_attempt {
                FirstAttemptWithoutOutput::NotSeen => met_damage,
                FirstAttemptWithoutOutput::NotDamaged => met_damage && self.produced > 0,
                FirstAttemptWithoutOutput::Damaged => {
                    met_damage || self.produced == 0 && !self.first_line_blank
                }
            };
    }

    fn retry(&mut self) {
        self.ends = EndOfTheData::WhereTheInputEnds;
        self.inflater.restart();
        match self.second_line {
            SecondLine::StartsAt(offset) => {
                self.read_again_from = Some(offset);
                self.second_attempt_from = Some(offset);
                self.consumed = offset;
                self.phase = Phase::Decoding(Attempt::Second);
            }
            SecondLine::NoLineEndYet => {
                self.phase = Phase::FindingTheNextLine {
                    after_a_line_end: false,
                };
            }
            SecondLine::AfterALineEnd => {
                self.phase = Phase::FindingTheNextLine {
                    after_a_line_end: true,
                };
            }
        }
    }

    fn find_the_next_line(&mut self, input: &[u8], after_a_line_end: bool) -> usize {
        match self.next_line_in(input, after_a_line_end) {
            NextLine::StartsAt(at) => {
                self.phase = Phase::Decoding(Attempt::Second);
                at
            }
            NextLine::NotReached { after_a_line_end } => {
                self.phase = Phase::FindingTheNextLine { after_a_line_end };
                input.len()
            }
        }
    }
}

impl<I: Inflater> Decoder for FirstAttempt<I> {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        if !input.iter().copied().all(is_white_space) {
            self.given = Given::MoreThanWhiteSpace;
        } else if last && self.given == Given::WhiteSpaceSoFar {
            self.given = Given::WhiteSpaceAlone;
        }
        let consumed = self.decode_within(input, last, output)?;
        if self.read_again_from.is_none() {
            self.consumed = self
                .consumed
                .saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
        }
        Ok(consumed)
    }

    fn finished(&self) -> Option<StageOutcome> {
        self.finished
    }

    fn cut_short_by_damage(&self) -> bool {
        self.cut_short_by_damage
    }

    fn ends(&self) -> EndOfTheData {
        self.ends
    }

    fn damage_met(&self) -> DocumentFlags {
        self.damage_met
    }

    fn decoded_from(&self) -> u64 {
        self.second_attempt_from
            .unwrap_or_else(|| u64::from(self.first_return_passed_over))
    }

    fn needed_beyond_the_limit(&self) -> Option<u64> {
        self.capacity.needed_beyond_the_limit()
    }

    fn read_again_from(&mut self) -> Option<u64> {
        self.read_again_from.take()
    }

    fn may_read_again(&self) -> bool {
        self.produced == 0
            && self.finished.is_none()
            && self.past_the_mark.is_none()
            && matches!(self.phase, Phase::Start | Phase::Decoding(Attempt::First))
    }

    fn begin_again_at(&mut self, offset: u64) {
        self.inflater.restart();
        self.damage_met.set(DocumentFlag::CompressedDataStartsLate);
        self.consumed = offset;
        self.second_attempt_from = Some(offset);
        self.second_line = SecondLine::StartsAt(offset);
        self.phase = Phase::Decoding(Attempt::Second);
    }
}

impl<I: Inflater> FirstAttempt<I> {
    fn decode_within(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        let mut at = 0usize;
        loop {
            if self.finished.is_some() {
                return Ok(input.len());
            }
            if self.past_the_mark.is_some() {
                self.reads_past_the_mark(input, last);
                return Ok(input.len());
            }
            match self.phase {
                Phase::Start => {
                    if let Some(consumed) = self.start(input, last, output) {
                        return Ok(consumed);
                    }
                    if input.first() == Some(&b'\r') && self.first_return == FirstReturn::PassedOver
                    {
                        at = 1;
                        self.first_return_passed_over = true;
                    }
                }
                Phase::FindingTheNextLine { after_a_line_end } => {
                    let rest = input.get(at..).unwrap_or_default();
                    at = at.saturating_add(self.find_the_next_line(rest, after_a_line_end));
                    if matches!(self.phase, Phase::FindingTheNextLine { .. }) {
                        if last {
                            self.finish(StageOutcome::Failed, false);
                        }
                        return Ok(at);
                    }
                    let found_at = u64::try_from(at).unwrap_or(u64::MAX);
                    self.second_attempt_from = Some(self.consumed.saturating_add(found_at));
                }
                Phase::Decoding(attempt) => {
                    if step_full(output) {
                        return Ok(at);
                    }
                    let before = output.len();
                    let from = input.get(at..).unwrap_or_default();
                    let (consumed, inflation) = self.inflater.inflate(from, output);
                    if attempt == Attempt::First {
                        let read = from.get(..consumed).unwrap_or_default();
                        let read_from = self
                            .consumed
                            .saturating_add(u64::try_from(at).unwrap_or(u64::MAX));
                        self.look_for_the_second_line(read, read_from);
                    }
                    at = at.saturating_add(consumed);
                    let appended = output.len().saturating_sub(before);
                    self.produced = self
                        .produced
                        .saturating_add(u64::try_from(appended).unwrap_or(u64::MAX));
                    if appended > 0 && !self.capacity.holds(self.produced) {
                        self.finished = Some(StageOutcome::Failed);
                        return Ok(input.len());
                    }
                    match inflation {
                        Inflation::Ended => {
                            self.ends = EndOfTheData::Marked;
                            self.ended(attempt, Ending::Whole);
                            if self.finished.is_some()
                                && self.what_follows_the_mark == WhatFollowsTheMark::IsLeftUndecoded
                            {
                                self.reads_past_the_mark(input.get(at..).unwrap_or_default(), last);
                                return Ok(input.len());
                            }
                        }
                        Inflation::Broken => {
                            self.ends = EndOfTheData::Marked;
                            self.ended(attempt, Ending::Broken);
                        }
                        Inflation::AtAnUnknownCode => {
                            self.ends = EndOfTheData::BeforeDataLeftUndecoded;
                            self.ended(attempt, Ending::Broken);
                        }
                        Inflation::Damaged => self.ended(attempt, Ending::Damaged),
                        Inflation::WorkSpent => return Err(InputError::WorkSpent),
                        Inflation::Producing => {}
                        Inflation::WantsInput => {
                            if last {
                                let ran_out = self.inflater.ran_out();
                                self.ends = if ran_out == RanOut::AfterItsLastData {
                                    EndOfTheData::Marked
                                } else {
                                    EndOfTheData::WhereTheInputEnds
                                };
                                let cut_short = ran_out == RanOut::InsideItsData;
                                self.finish(StageOutcome::Decoded, cut_short);
                                return Ok(input.len());
                            }
                            return Ok(at);
                        }
                    }
                    if self.read_again_from.is_some() {
                        return Ok(at);
                    }
                }
            }
        }
    }
}
