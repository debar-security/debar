use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::InputError;

use std::cmp::Ordering;

use crate::pdf::filters::{Capacity, Decoder, EndOfTheData, PastTheMark, StageOutcome, step_full};

const END_OF_DATA: u8 = 128;
const REPEATS_FROM: u16 = 257;

pub struct RunLength {
    produced: u64,
    runs_uncharged: usize,
    capacity: Capacity,
    past_the_mark: Option<PastTheMark>,
    finished: Option<StageOutcome>,
    work: WorkMeter,
}

impl RunLength {
    pub fn new(limit: Option<u64>, work: &WorkMeter) -> Self {
        Self {
            produced: 0,
            runs_uncharged: 0,
            capacity: Capacity::new(limit),
            past_the_mark: None,
            finished: None,
            work: work.clone(),
        }
    }

    fn fail(&mut self, input: &[u8]) -> usize {
        self.finished = Some(StageOutcome::Failed);
        input.len()
    }

    fn after_the_mark(&mut self, input: &[u8], from: usize, last: bool) -> usize {
        let past_the_mark = self
            .past_the_mark
            .get_or_insert(PastTheMark::of_data_that_was(StageOutcome::Decoded));
        past_the_mark.reads(input.get(from..).unwrap_or_default(), last);
        self.finished = past_the_mark.finished();
        input.len()
    }
}

impl RunLength {
    fn decoded_within(&mut self, input: &[u8], last: bool, output: &mut Vec<u8>) -> usize {
        if self.past_the_mark.is_some() {
            return self.after_the_mark(input, 0, last);
        }
        let mut at = 0usize;
        loop {
            if step_full(output) {
                return at;
            }
            let Some(run) = input.get(at).copied() else {
                if last {
                    self.finished = Some(StageOutcome::Decoded);
                }
                return at;
            };
            self.runs_uncharged = self.runs_uncharged.saturating_add(1);
            let body = at.saturating_add(1);
            match run.cmp(&END_OF_DATA) {
                Ordering::Less => {
                    let count = usize::from(run).saturating_add(1);
                    let Some(literal) = input.get(body..body.saturating_add(count)) else {
                        if last {
                            return self.fail(input);
                        }
                        return at;
                    };
                    let after = self
                        .produced
                        .saturating_add(u64::from(run))
                        .saturating_add(1);
                    if !self.capacity.holds(after) {
                        return self.fail(input);
                    }
                    output.extend_from_slice(literal);
                    self.produced = after;
                    at = body.saturating_add(count);
                }
                Ordering::Greater => {
                    let Some(repeated) = input.get(body).copied() else {
                        if last {
                            return self.fail(input);
                        }
                        return at;
                    };
                    let count = REPEATS_FROM.saturating_sub(u16::from(run));
                    let needed = self
                        .produced
                        .saturating_add(u64::from(count))
                        .saturating_add(1);
                    if !self.capacity.holds(needed) {
                        return self.fail(input);
                    }
                    output.resize(output.len().saturating_add(usize::from(count)), repeated);
                    self.produced = self.produced.saturating_add(u64::from(count));
                    at = body.saturating_add(1);
                }
                Ordering::Equal => return self.after_the_mark(input, body, last),
            }
        }
    }
}

impl Decoder for RunLength {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        let consumed = self.decoded_within(input, last, output);
        self.work
            .charge_setup_within_the_budget(SetupWork::RunsRepeated {
                runs: std::mem::take(&mut self.runs_uncharged),
            })?;
        Ok(consumed)
    }

    fn finished(&self) -> Option<StageOutcome> {
        self.finished
    }

    fn ends(&self) -> EndOfTheData {
        self.past_the_mark
            .map_or(EndOfTheData::WhereTheInputEnds, PastTheMark::ends)
    }

    fn needed_beyond_the_limit(&self) -> Option<u64> {
        self.capacity.needed_beyond_the_limit()
    }
}
