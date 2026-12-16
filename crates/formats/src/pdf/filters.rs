mod ascii85;
mod ascii_hex;
mod first_attempt;
mod flate;
mod lzw;
mod pending_input;
mod run_length;

use std::cell::Cell;
use std::rc::Rc;

use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::InputError;

use crate::pdf::filters::pending_input::PendingInput;
use crate::pdf::objects::Filter;
use crate::pulled::{Pull, Reading, SourceHolds, WindowSource};

pub const DECODED_IN_STEPS_OF: u64 = 256 * 1024;
const MOST_OUTPUT_PER_STEP: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageOutcome {
    Decoded,
    Failed,
    Untouched,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageReport {
    pub outcome: StageOutcome,
    pub produced: u64,
    pub needed_beyond_the_limit: Option<u64>,
}

impl StageReport {
    const UNFINISHED: Self = Self {
        outcome: StageOutcome::Failed,
        produced: 0,
        needed_beyond_the_limit: None,
    };
}

pub trait Decoded: Pull {
    fn kept_bytes(&self) -> u64;
}

impl Decoded for WindowSource<'_> {
    fn kept_bytes(&self) -> u64 {
        0
    }
}

pub trait Decoder {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError>;

    fn kept_bytes(&self) -> u64;

    fn finished(&self) -> Option<StageOutcome>;

    fn needed_beyond_the_limit(&self) -> Option<u64> {
        None
    }

    fn read_again_from(&mut self) -> Option<u64> {
        None
    }

    fn begin_again_at(&mut self, _offset: u64) {}

    fn may_read_again(&self) -> bool {
        false
    }
}

pub struct Capacity {
    reserved: u64,
    limit: Option<u64>,
    needed_beyond_the_limit: Option<u64>,
}

impl Capacity {
    pub const fn new(limit: Option<u64>) -> Self {
        Self {
            reserved: DECODED_IN_STEPS_OF,
            limit,
            needed_beyond_the_limit: None,
        }
    }

    pub fn holds(&mut self, needed: u64) -> bool {
        while needed > self.reserved {
            let grown = self.reserved.saturating_add(DECODED_IN_STEPS_OF);
            if self.limit.is_some_and(|limit| grown > limit) {
                self.needed_beyond_the_limit = Some(grown);
                return false;
            }
            self.reserved = grown;
        }
        true
    }

    pub const fn needed_beyond_the_limit(&self) -> Option<u64> {
        self.needed_beyond_the_limit
    }
}

pub const fn step_full(output: &[u8]) -> bool {
    output.len() >= MOST_OUTPUT_PER_STEP
}

pub type SourceFactory<'a> = Rc<dyn Fn(Reading) -> Box<dyn Decoded + 'a> + 'a>;

struct Chain<'a> {
    source: SourceFactory<'a>,
    places: Vec<PlaceInTheChain>,
    limit: Option<u64>,
    work: WorkMeter,
    room: Option<Rc<HeldRoom>>,
}

pub struct HeldRoom {
    most: u64,
    held: Cell<u64>,
}

impl HeldRoom {
    pub fn within(most: u64) -> Rc<Self> {
        Rc::new(Self {
            most,
            held: Cell::new(0),
        })
    }

    pub fn nothing_taken(self: &Rc<Self>) -> TakenFromTheRoom {
        TakenFromTheRoom {
            room: Rc::clone(self),
            bytes: 0,
        }
    }

    #[cfg(test)]
    fn held(&self) -> u64 {
        self.held.get()
    }
}

pub struct TakenFromTheRoom {
    room: Rc<HeldRoom>,
    bytes: u64,
}

impl TakenFromTheRoom {
    pub fn covers(&mut self, bytes: &Vec<u8>) -> bool {
        self.covers_capacity(capacity_of(bytes))
    }

    fn most_it_could_cover(&self) -> u64 {
        let others = self.room.held.get().saturating_sub(self.bytes);
        self.room.most.saturating_sub(others)
    }

    pub fn covers_capacity(&mut self, capacity: u64) -> bool {
        let others = self.room.held.get().checked_sub(self.bytes);
        let held = others.and_then(|others| others.checked_add(capacity));
        match held {
            Some(held) if held <= self.room.most || capacity <= self.bytes => {
                self.room.held.set(held);
                self.bytes = capacity;
                true
            }
            _ => false,
        }
    }
}

impl Drop for TakenFromTheRoom {
    fn drop(&mut self) {
        let left = self.room.held.get().checked_sub(self.bytes);
        debug_assert!(left.is_some(), "the room gave back more than it held");
        self.room.held.set(left.unwrap_or(0));
    }
}

pub struct Resume<'r> {
    pub retry_points: &'r [Option<u64>],
    pub room: Option<Rc<HeldRoom>>,
}

struct RetryInput {
    from: u64,
    bytes: Vec<u8>,
    taken: TakenFromTheRoom,
}

struct PlaceInTheChain {
    filter: Filter,
    report: Rc<Cell<StageReport>>,
    held_alone: Rc<Cell<SourceHolds>>,
    begins_again_at: Rc<Cell<Option<u64>>>,
}

impl<'a> Chain<'a> {
    fn stages(self: &Rc<Self>, through: usize, reading: Reading) -> Box<dyn Decoded + 'a> {
        let mut output = (self.source)(reading);
        for (position, place) in self.places.iter().enumerate().take(through) {
            let mut decoder = decoder(place.filter, self.limit, &self.work);
            let begins_again_at = place.begins_again_at.get();
            if let Some(offset) = begins_again_at {
                decoder.begin_again_at(offset);
            }
            let begins_at = begins_again_at.unwrap_or(0);
            let retry_input = self
                .room
                .as_ref()
                .filter(|_| decoder.may_read_again())
                .map(|room| RetryInput {
                    from: begins_at,
                    bytes: Vec::new(),
                    taken: room.nothing_taken(),
                });
            output = Box::new(FilterStage {
                chain: Rc::clone(self),
                position,
                upstream: output,
                left_to_skip: begins_at,
                input_at: begins_at,
                decoder,
                pending: PendingInput::new(),
                upstream_finished: false,
                produced: 0,
                report: Rc::clone(&place.report),
                held_alone: Rc::clone(&place.held_alone),
                retry_input,
                replayed: None,
            });
        }
        output
    }
}

struct FilterStage<'a> {
    chain: Rc<Chain<'a>>,
    position: usize,
    upstream: Box<dyn Decoded + 'a>,
    left_to_skip: u64,
    input_at: u64,
    decoder: Box<dyn Decoder>,
    pending: PendingInput,
    upstream_finished: bool,
    produced: u64,
    report: Rc<Cell<StageReport>>,
    held_alone: Rc<Cell<SourceHolds>>,
    retry_input: Option<RetryInput>,
    replayed: Option<TakenFromTheRoom>,
}

impl FilterStage<'_> {
    fn noted_as_held(&self, step_held: usize, handed_on: usize) {
        let kept_for_a_first_pass_retry = self
            .retry_input
            .as_ref()
            .map_or(0, |retry| capacity_of(&retry.bytes));
        let alone = self
            .kept_bytes()
            .saturating_sub(self.upstream.kept_bytes())
            .saturating_sub(kept_for_a_first_pass_retry)
            .saturating_add(u64::try_from(step_held).unwrap_or(u64::MAX));
        self.held_alone
            .set(self.held_alone.get().at_most(SourceHolds {
                state: alone,
                pulled_at_once: u64::try_from(handed_on).unwrap_or(u64::MAX),
            }));
    }

    fn refill(&mut self) -> Result<(), InputError> {
        while !self.upstream_finished {
            let written_into = self.pending.written_into();
            let held = written_into.len();
            if !self.upstream.pull(written_into)? {
                self.upstream_finished = true;
            }
            self.noted_as_held(MOST_OUTPUT_PER_STEP, 0);
            let written_into = self.pending.written_into();
            let skipped = skippable(self.left_to_skip, written_into.len().saturating_sub(held));
            written_into.drain(held..held.saturating_add(skipped));
            self.left_to_skip = self
                .left_to_skip
                .saturating_sub(u64::try_from(skipped).unwrap_or(u64::MAX));
            if self.left_to_skip == 0 {
                break;
            }
        }
        if self.left_to_skip > 0 {
            let received = self.input_at.saturating_sub(self.left_to_skip);
            return Err(InputError::BeyondTheEnd {
                offset: received,
                wanted: self.left_to_skip,
                length: received,
            });
        }
        Ok(())
    }

    fn read_again_from(&mut self, offset: u64) {
        if let Some(place) = self.chain.places.get(self.position) {
            place.begins_again_at.set(Some(offset));
        }
        if offset >= self.input_at {
            self.let_go_of_the_retry_input();
            return;
        }
        if self.replayed_from_the_retry_input(offset) {
            return;
        }
        self.upstream = self.chain.stages(self.position, Reading::Again);
        self.upstream_finished = false;
        self.left_to_skip = offset;
        self.input_at = offset;
        self.replayed = None;
        self.pending = PendingInput::new();
    }

    fn kept_for_a_retry(&mut self, consumed: usize) {
        let Some(retry) = self.retry_input.as_mut() else {
            return;
        };
        let kept = self
            .pending
            .unread()
            .get(..consumed)
            .filter(|read| room_made_for(&mut retry.bytes, &mut retry.taken, read.len()));
        match kept {
            Some(read) => retry.bytes.extend_from_slice(read),
            None => self.let_go_of_the_retry_input(),
        }
    }

    fn let_go_of_the_retry_input(&mut self) {
        self.retry_input = None;
    }

    fn replayed_from_the_retry_input(&mut self, offset: u64) -> bool {
        let Some(mut retry) = self.retry_input.take() else {
            return false;
        };
        let skipped = offset
            .checked_sub(retry.from)
            .and_then(|skipped| usize::try_from(skipped).ok())
            .filter(|skipped| *skipped <= retry.bytes.len());
        let Some(skipped) = skipped else {
            return false;
        };
        if !room_made_for(&mut retry.bytes, &mut retry.taken, self.pending.len()) {
            return false;
        }
        retry.bytes.extend_from_slice(self.pending.unread());
        self.pending = PendingInput::resuming_within(retry.bytes, skipped);
        self.input_at = offset;
        self.replayed = Some(retry.taken);
        true
    }

    fn release_what_was_replayed_once_read(&mut self) {
        if self.pending.is_empty() && self.replayed.take().is_some() {
            self.pending = PendingInput::new();
        }
    }

    fn finish(&mut self, outcome: StageOutcome) -> Result<(), InputError> {
        self.let_go_of_the_retry_input();
        self.replayed = None;
        self.pending = PendingInput::new();
        self.report.set(StageReport {
            outcome,
            produced: self.produced,
            needed_beyond_the_limit: self.decoder.needed_beyond_the_limit(),
        });
        self.pending.clear();
        while !self.upstream_finished {
            self.pending.clear();
            self.refill()?;
        }
        self.pending.clear();
        Ok(())
    }
}

fn capacity_of(bytes: &Vec<u8>) -> u64 {
    u64::try_from(bytes.capacity()).unwrap_or(u64::MAX)
}

pub fn room_made_for(bytes: &mut Vec<u8>, taken: &mut TakenFromTheRoom, more: usize) -> bool {
    let needed = bytes.len().saturating_add(more);
    if needed <= bytes.capacity() {
        return true;
    }
    let doubled = bytes.capacity().saturating_mul(2).max(needed);
    let target = doubled.min(usize::try_from(taken.most_it_could_cover()).unwrap_or(usize::MAX));
    if target < needed || !taken.covers_capacity(u64::try_from(target).unwrap_or(u64::MAX)) {
        return false;
    }
    bytes.reserve_exact(target.saturating_sub(bytes.len()));
    taken.covers(bytes)
}

impl Decoded for FilterStage<'_> {
    fn kept_bytes(&self) -> u64 {
        u64::try_from(self.pending.capacity())
            .unwrap_or(u64::MAX)
            .saturating_add(
                self.retry_input
                    .as_ref()
                    .map_or(0, |retry| capacity_of(&retry.bytes)),
            )
            .saturating_add(self.decoder.kept_bytes())
            .saturating_add(self.upstream.kept_bytes())
    }
}

fn skippable(left: u64, available: usize) -> usize {
    usize::try_from(left).unwrap_or(usize::MAX).min(available)
}

impl Pull for FilterStage<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let mut decoded_in_this_step = Vec::with_capacity(MOST_OUTPUT_PER_STEP);
        loop {
            if let Some(outcome) = self.decoder.finished() {
                self.finish(outcome)?;
                return Ok(false);
            }
            if self.pending.is_empty() {
                self.refill()?;
            }
            decoded_in_this_step.clear();
            let consumed = self
                .decoder
                .decode(
                    self.pending.unread(),
                    self.upstream_finished,
                    &mut decoded_in_this_step,
                )?
                .min(self.pending.len());
            self.kept_for_a_retry(consumed);
            self.noted_as_held(decoded_in_this_step.capacity(), 0);
            self.pending.consume(consumed);
            self.release_what_was_replayed_once_read();
            self.input_at = self
                .input_at
                .saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
            if let Some(offset) = self.decoder.read_again_from() {
                self.read_again_from(offset);
            }
            let appended = decoded_in_this_step.len();
            self.chain.work.charge_bytes_within_the_budget(
                ByteWork::Decoded,
                u64::try_from(appended.max(consumed)).unwrap_or(u64::MAX),
            )?;
            self.noted_as_held(decoded_in_this_step.capacity(), appended);
            into.extend_from_slice(&decoded_in_this_step);
            if appended > 0 || !self.decoder.may_read_again() {
                self.let_go_of_the_retry_input();
            }
            if appended > 0 {
                self.produced = self
                    .produced
                    .saturating_add(u64::try_from(appended).unwrap_or(u64::MAX));
                return Ok(true);
            }
            if consumed == 0 && self.decoder.finished().is_none() {
                if self.upstream_finished {
                    self.finish(StageOutcome::Failed)?;
                    return Ok(false);
                }
                self.refill()?;
            }
        }
    }
}

pub struct Pipeline<'a> {
    pub output: Box<dyn Decoded + 'a>,
    pub reports: Vec<Rc<Cell<StageReport>>>,
    held_alone: Vec<Rc<Cell<SourceHolds>>>,
    retry_points: Vec<Rc<Cell<Option<u64>>>>,
}

impl Pipeline<'_> {
    pub fn holds_through(&self, through: usize) -> SourceHolds {
        let Some(last) = through.checked_sub(1) else {
            return SourceHolds::OF_A_WINDOW_SOURCE;
        };
        let Some(handing_on) = self.held_alone.get(last) else {
            return SourceHolds::UNMEASURED;
        };
        SourceHolds {
            state: self
                .held_alone
                .iter()
                .take(through)
                .fold(0, |state, stage| state.saturating_add(stage.get().state)),
            pulled_at_once: handing_on.get().pulled_at_once,
        }
    }

    pub fn retry_points(&self) -> Vec<Option<u64>> {
        self.retry_points.iter().map(|point| point.get()).collect()
    }
}

pub fn pipeline<'a>(
    source: SourceFactory<'a>,
    filters: &[Filter],
    limit: Option<u64>,
    reading: Reading,
    work: &WorkMeter,
    resume: Resume<'_>,
) -> Pipeline<'a> {
    let chain = Rc::new(Chain {
        source,
        places: filters
            .iter()
            .zip(
                resume
                    .retry_points
                    .iter()
                    .copied()
                    .chain(std::iter::repeat(None)),
            )
            .map(|(filter, retry_point)| PlaceInTheChain {
                filter: *filter,
                report: Rc::new(Cell::new(StageReport::UNFINISHED)),
                held_alone: Rc::new(Cell::new(SourceHolds::NOTHING)),
                begins_again_at: Rc::new(Cell::new(retry_point)),
            })
            .collect(),
        limit,
        work: work.clone(),
        room: resume.room,
    });
    let reports = chain
        .places
        .iter()
        .map(|place| Rc::clone(&place.report))
        .collect();
    let held_alone = chain
        .places
        .iter()
        .map(|place| Rc::clone(&place.held_alone))
        .collect();
    let retry_points = chain
        .places
        .iter()
        .map(|place| Rc::clone(&place.begins_again_at))
        .collect();
    let output = chain.stages(filters.len(), reading);
    Pipeline {
        output,
        reports,
        held_alone,
        retry_points,
    }
}

fn decoder(filter: Filter, limit: Option<u64>, work: &WorkMeter) -> Box<dyn Decoder> {
    match filter {
        Filter::AsciiHex => Box::new(ascii_hex::AsciiHex::new()),
        Filter::Ascii85 => Box::new(ascii85::Ascii85::new()),
        Filter::Flate => Box::new(flate::flate(limit, work)),
        Filter::Lzw => Box::new(lzw::lzw(limit)),
        Filter::RunLength => Box::new(run_length::RunLength::new(limit)),
        Filter::Fax | Filter::Dct | Filter::Jpx => Box::new(Settled(StageOutcome::Untouched)),
        Filter::Crypt => Box::new(Settled(StageOutcome::Failed)),
    }
}

struct Settled(StageOutcome);

impl Decoder for Settled {
    fn decode(
        &mut self,
        input: &[u8],
        _last: bool,
        _output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        Ok(input.len())
    }

    fn kept_bytes(&self) -> u64 {
        0
    }

    fn finished(&self) -> Option<StageOutcome> {
        Some(self.0)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use debar_matching::{SetupWork, WorkMeter};
    use debar_platform::input::{InputError, ObjectBytes};
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

    use std::cell::Cell;
    use std::rc::Rc;

    use super::{
        Decoded, HeldRoom, Pipeline, Resume, SourceFactory, StageOutcome, StageReport,
        room_made_for,
    };
    use crate::object::{Object, Regenerable};
    use crate::pdf::objects::Filter;
    use crate::pulled::{Pull, PullFactory, Reading, Regenerated, WindowSource};

    #[test]
    fn a_stage_pulled_into_bytes_already_held_decodes_the_whole_stream() {
        let decoded = vec![b'a'; 300 * 1024];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&decoded).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut stage = pipeline(
            held(compressed),
            &[Filter::Flate],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        )
        .output;
        let already_held = 100 * 1024;
        let mut into = vec![0u8; already_held];

        while stage.pull(&mut into).unwrap() {}

        assert_eq!(into.len() - already_held, decoded.len());
    }

    struct HeldWhilePulled<'a> {
        decoding: Box<dyn Decoded + 'a>,
        most_kept: Rc<Cell<u64>>,
    }

    impl Pull for HeldWhilePulled<'_> {
        fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
            let pulled = self.decoding.pull(into)?;
            self.most_kept
                .set(self.most_kept.get().max(self.decoding.kept_bytes()));
            Ok(pulled)
        }
    }

    struct HeldAndDeclared {
        windows: u64,
        decoder: u64,
        declared: u64,
    }

    fn held_and_declared_decoding_again(measured: &[Filter], through: usize) -> HeldAndDeclared {
        let mut state = 0x2545_f491_u32;
        let decoded: Vec<u8> = (0..4usize << 20)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                b'a' + state.to_be_bytes()[0] % 16
            })
            .collect();
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&decoded).unwrap();
        let compressed = Object::held(encoder.finish().unwrap(), WorkMeter::unlimited());
        let length = u64::try_from(decoded.len()).unwrap();
        let source: SourceFactory<'_> = {
            let compressed = compressed.clone();
            let stream_length = compressed.length();
            Rc::new(move |reading| {
                Box::new(WindowSource::new(
                    compressed.clone(),
                    0,
                    stream_length,
                    reading,
                ))
            })
        };
        let mut measuring = pipeline(
            Rc::clone(&source),
            measured,
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        let mut fresh = Vec::new();
        while measuring.output.pull(&mut fresh).unwrap() {
            fresh.clear();
        }
        let decoded_again = measured[..through].to_vec();
        let most_kept = Rc::new(Cell::new(0));
        let factory: PullFactory<'_> = {
            let most_kept = Rc::clone(&most_kept);
            Box::new(move || {
                Box::new(HeldWhilePulled {
                    decoding: pipeline(
                        Rc::clone(&source),
                        &decoded_again,
                        None,
                        Reading::Again,
                        &WorkMeter::unlimited(),
                    )
                    .output,
                    most_kept: Rc::clone(&most_kept),
                })
            })
        };
        let object = Regenerated::new(factory, length, measuring.holds_through(through));

        let mut page = vec![0u8; 16 * 1024];
        let mut most_held = 0;
        for start in (0..decoded.len()).step_by(page.len()) {
            object
                .read_at(u64::try_from(start).unwrap(), &mut page)
                .unwrap();
            for behind in 2..=5 {
                object
                    .read_again_at(u64::try_from(start / behind).unwrap(), &mut page)
                    .unwrap();
            }
            most_held = most_held.max(object.bytes_held_reading());
        }
        HeldAndDeclared {
            windows: most_held,
            decoder: most_kept.get(),
            declared: object.most_reading_state_bytes(),
        }
    }

    fn holds_no_more_than_it_declares(measured: &[Filter], through: usize) {
        let held = held_and_declared_decoding_again(measured, through);
        assert!(
            held.decoder > 0 && held.windows + 5 * held.decoder <= held.declared,
            "held {} bytes of windows and {} of decoder state at most, declared {}",
            held.windows,
            held.decoder,
            held.declared
        );
    }

    #[test]
    fn a_pdf_stream_decoded_again_holds_no_more_than_its_reading_declares() {
        holds_no_more_than_it_declares(&[Filter::Flate], 1);
    }

    #[test]
    fn a_pdf_stream_decoded_again_through_fewer_filters_than_measured_holds_no_more_than_it_declares()
     {
        holds_no_more_than_it_declares(&[Filter::Flate, Filter::Dct], 1);
    }

    #[test]
    fn a_regenerated_pdf_stream_whose_decode_ran_out_of_work_reads_again_from_its_start() {
        let decoded: Vec<u8> = (0..1usize << 20)
            .map(|at| {
                u8::try_from(at % 251)
                    .unwrap()
                    .wrapping_add(u8::try_from(at >> 16).unwrap())
            })
            .collect();
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&decoded).unwrap();
        let compressed = encoder.finish().unwrap();
        let length = u64::try_from(decoded.len()).unwrap();
        let stream_of = |work: &WorkMeter| {
            let compressed = Object::held(compressed.clone(), work.clone());
            let work_of_the_stream = work.clone();
            let factory: PullFactory<'_> = Box::new(move || {
                let compressed = compressed.clone();
                let length = compressed.length();
                let source: SourceFactory<'_> = Rc::new(move |reading| {
                    Box::new(WindowSource::new(compressed.clone(), 0, length, reading))
                });
                pipeline(
                    source,
                    &[Filter::Flate],
                    None,
                    Reading::Again,
                    &work_of_the_stream,
                )
                .output
            });
            Object::regenerable(
                Box::new(Regenerated::new(
                    factory,
                    length,
                    crate::pulled::SourceHolds::NOTHING,
                )),
                work.clone(),
                crate::object::ReadingCharged::of_nothing(),
            )
        };
        let measuring = WorkMeter::unlimited();
        stream_of(&measuring).read_at(0, &mut [0u8; 4]).unwrap();
        let work = WorkMeter::allowing(measuring.spent() + 1);
        let stream = stream_of(&work);
        stream.read_at(0, &mut [0u8; 4]).unwrap();

        let past_the_work = stream.read_at(length - 4, &mut [0u8; 4]);
        let tail_from = decoded.len() - (256 << 10);
        let mut tail_read_again = vec![0u8; decoded.len() - tail_from];
        let read_again = work.uncharged_while(|| {
            stream.read_at(u64::try_from(tail_from).unwrap(), &mut tail_read_again)
        });

        assert!(matches!(past_the_work, Err(InputError::WorkSpent)));
        assert!(read_again.is_ok(), "{read_again:?}");
        assert!(tail_read_again == decoded[tail_from..]);
    }

    fn pipeline<'a>(
        source: SourceFactory<'a>,
        filters: &[Filter],
        limit: Option<u64>,
        reading: Reading,
        work: &WorkMeter,
    ) -> Pipeline<'a> {
        let resume = Resume {
            retry_points: &[],
            room: None,
        };
        super::pipeline(source, filters, limit, reading, work, resume)
    }

    fn held(stream: Vec<u8>) -> SourceFactory<'static> {
        counted(stream, Rc::new(Cell::new(0)))
    }

    fn counted(stream: Vec<u8>, built: Rc<Cell<u64>>) -> SourceFactory<'static> {
        let length = u64::try_from(stream.len()).unwrap();
        let object = Object::held(stream, WorkMeter::unlimited());
        Rc::new(move |reading| {
            built.set(built.get() + 1);
            Box::new(WindowSource::new(object.clone(), 0, length, reading))
        })
    }

    fn zlib(contents: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(contents).unwrap();
        encoder.finish().unwrap()
    }

    fn hex(contents: &[u8]) -> Vec<u8> {
        contents
            .iter()
            .flat_map(|byte| format!("{byte:02x}").into_bytes())
            .chain(*b">")
            .collect()
    }

    fn after_a_first_line_that_inflates_to_nothing(second_line: &[u8]) -> Vec<u8> {
        [&[0x78, 0x9c, b'\r'], second_line].concat()
    }

    fn empty_stored_blocks_then_a_line_then(second_line: &[u8]) -> Vec<u8> {
        const ZLIB_HEADER: &[u8] = &[0x78, 0x9c];
        const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];
        let mut stream = ZLIB_HEADER.to_vec();
        while stream.len() < 2 * 1024 * 1024 {
            stream.extend_from_slice(EMPTY_STORED_BLOCK);
        }
        stream.push(b'\r');
        stream.extend_from_slice(second_line);
        stream
    }

    fn decoded(source: SourceFactory<'static>, filters: &[Filter]) -> (Vec<u8>, Vec<StageOutcome>) {
        let decoding = pipeline(
            source,
            filters,
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        let mut stage = decoding.output;
        let mut into = Vec::new();
        while stage.pull(&mut into).unwrap() {}
        let outcomes = decoding
            .reports
            .iter()
            .map(|report| report.get().outcome)
            .collect();
        (into, outcomes)
    }

    #[test]
    fn a_flate_stream_failing_after_megabytes_without_output_is_inflated_again_from_its_second_line()
     {
        let contents = b"the second line holds the zlib stream".repeat(100);
        let stream = empty_stored_blocks_then_a_line_then(&zlib(&contents));

        let (output, outcomes) = decoded(held(stream), &[Filter::Flate]);

        assert!(output == contents);
        assert_eq!(outcomes, [StageOutcome::Decoded]);
    }

    #[test]
    fn a_flate_stage_retried_after_another_filter_leaves_that_filter_decoded_to_its_end() {
        let contents = b"the second line holds the zlib stream".repeat(100);
        for flate_input in [
            after_a_first_line_that_inflates_to_nothing(&zlib(&contents)),
            empty_stored_blocks_then_a_line_then(&zlib(&contents)),
        ] {
            let (output, outcomes) =
                decoded(held(hex(&flate_input)), &[Filter::AsciiHex, Filter::Flate]);

            assert!(output == contents);
            assert_eq!(outcomes, [StageOutcome::Decoded, StageOutcome::Decoded]);
        }
    }

    #[test]
    fn the_reports_a_verdict_is_built_from_count_each_stage_once_however_many_stages_are_rebuilt_to_read_again()
     {
        const RETRIED_FLATE_FILTERS: usize = 4;
        let mut layers = vec![b"payload at the bottom".repeat(50)];
        for _ in 0..RETRIED_FLATE_FILTERS {
            let inner = layers.last().unwrap();
            layers.push(after_a_first_line_that_inflates_to_nothing(&zlib(inner)));
        }
        let stream = hex(layers.last().unwrap());
        let mut filters = vec![Filter::AsciiHex];
        filters.extend([Filter::Flate; RETRIED_FLATE_FILTERS]);
        let built = Rc::new(Cell::new(0));
        let decoding = pipeline(
            counted(stream, Rc::clone(&built)),
            &filters,
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        let mut stage = decoding.output;
        let mut output = Vec::new();

        while stage.pull(&mut output).unwrap() {}

        assert!(output == layers[0]);
        assert!(built.get() > 1, "no stage was rebuilt to read again");
        let reports: Vec<StageReport> =
            decoding.reports.iter().map(|report| report.get()).collect();
        let produced_once: Vec<StageReport> = layers
            .iter()
            .rev()
            .map(|layer| StageReport {
                outcome: StageOutcome::Decoded,
                produced: u64::try_from(layer.len()).unwrap(),
                needed_beyond_the_limit: None,
            })
            .collect();
        assert_eq!(reports, produced_once);
    }

    fn stored_blocks_of(length: usize, then_a_line_of: &[u8]) -> Vec<u8> {
        const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];
        let mut stream = vec![0x78, 0x9c];
        while stream.len() < length {
            stream.extend_from_slice(EMPTY_STORED_BLOCK);
        }
        stream.push(b'\r');
        stream.extend_from_slice(then_a_line_of);
        stream
    }

    #[test]
    fn held_input_filled_in_small_steps_up_to_its_room_copies_at_most_twice_what_it_holds() {
        const ROOM: usize = 16 * 1024 * 1024 - 4096;
        const STEP: usize = 4 * 1024;
        let room = HeldRoom::within(u64::try_from(ROOM).unwrap());
        let mut taken = room.nothing_taken();
        let mut held = Vec::new();
        let mut copied_by_growing = 0usize;

        while held.len() + STEP <= ROOM {
            let capacity = held.capacity();
            assert!(room_made_for(&mut held, &mut taken, STEP));
            if held.capacity() != capacity {
                copied_by_growing += held.len();
            }
            held.extend_from_slice(&[0u8; STEP]);
        }

        assert!(!room_made_for(&mut held, &mut taken, STEP));
        assert!(
            copied_by_growing <= 2 * held.len(),
            "{copied_by_growing} bytes copied growing to {} bytes in steps of {STEP}",
            held.len()
        );
    }

    fn layers_retried_after(failed_attempt_bytes: usize, filters: usize) -> Vec<Vec<u8>> {
        let mut layers = vec![b"payload at the bottom".repeat(50)];
        for _ in 0..filters {
            let inner = layers.last().unwrap();
            layers.push(stored_blocks_of(failed_attempt_bytes, &zlib(inner)));
        }
        layers
    }

    fn decoded_to_the_end(decoding: &mut Pipeline<'_>) -> Vec<u8> {
        let mut output = Vec::new();
        while decoding.output.pull(&mut output).unwrap() {}
        output
    }

    fn reports_of(decoding: &Pipeline<'_>) -> Vec<StageReport> {
        decoding.reports.iter().map(|report| report.get()).collect()
    }

    const RETRIED_FILTERS: usize = 8;
    const FAILED_ATTEMPT_BYTES: usize = 64 * 1024;

    #[test]
    fn a_retry_whose_input_fits_the_held_room_decodes_it_again_without_building_the_source_again() {
        let layers = layers_retried_after(FAILED_ATTEMPT_BYTES, RETRIED_FILTERS);
        let room = HeldRoom::within(u64::MAX);
        let built = Rc::new(Cell::new(0));
        let mut decoding = super::pipeline(
            counted(layers.last().unwrap().clone(), Rc::clone(&built)),
            &[Filter::Flate; RETRIED_FILTERS],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
            Resume {
                retry_points: &[],
                room: Some(Rc::clone(&room)),
            },
        );

        let output = decoded_to_the_end(&mut decoding);

        assert!(output == layers[0]);
        assert_eq!(built.get(), 1);
        assert_eq!(room.held(), 0);
        assert!(decoding.retry_points().iter().all(Option::is_some));
    }

    #[test]
    fn a_retry_whose_input_does_not_fit_the_held_room_builds_the_source_again_once() {
        let layers = layers_retried_after(FAILED_ATTEMPT_BYTES, RETRIED_FILTERS);
        let room = HeldRoom::within(u64::try_from(FAILED_ATTEMPT_BYTES).unwrap() / 2);
        let built = Rc::new(Cell::new(0));
        let mut decoding = super::pipeline(
            counted(layers.last().unwrap().clone(), Rc::clone(&built)),
            &[Filter::Flate; RETRIED_FILTERS],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
            Resume {
                retry_points: &[],
                room: Some(Rc::clone(&room)),
            },
        );

        let output = decoded_to_the_end(&mut decoding);

        assert!(output == layers[0]);
        assert_eq!(built.get(), 1 + u64::try_from(RETRIED_FILTERS).unwrap());
        assert_eq!(room.held(), 0);
    }

    #[test]
    fn a_decoding_resumed_at_the_retry_points_an_earlier_one_learned_builds_its_source_once() {
        let layers = layers_retried_after(FAILED_ATTEMPT_BYTES, RETRIED_FILTERS);
        let stream = layers.last().unwrap().clone();
        let mut learning = pipeline(
            held(stream.clone()),
            &[Filter::Flate; RETRIED_FILTERS],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        let learned_output = decoded_to_the_end(&mut learning);
        let retry_points = learning.retry_points();
        let built = Rc::new(Cell::new(0));

        let mut resumed = super::pipeline(
            counted(stream, Rc::clone(&built)),
            &[Filter::Flate; RETRIED_FILTERS],
            None,
            Reading::Again,
            &WorkMeter::unlimited(),
            Resume {
                retry_points: &retry_points,
                room: None,
            },
        );
        let output = decoded_to_the_end(&mut resumed);

        assert!(output == learned_output);
        assert!(output == layers[0]);
        assert_eq!(built.get(), 1);
        assert_eq!(reports_of(&resumed), reports_of(&learning));
    }

    fn work_to_decode_holding_every_retry(filters: usize) -> u64 {
        let layers = layers_retried_after(FAILED_ATTEMPT_BYTES, filters);
        let work = WorkMeter::unlimited();
        let mut decoding = super::pipeline(
            held(layers.last().unwrap().clone()),
            &vec![Filter::Flate; filters],
            None,
            Reading::First,
            &work,
            Resume {
                retry_points: &[],
                room: Some(HeldRoom::within(u64::MAX)),
            },
        );
        assert!(decoded_to_the_end(&mut decoding) == layers[0]);
        work.spent()
    }

    #[test]
    fn the_work_of_retried_filters_whose_input_is_held_grows_with_their_number_not_its_square() {
        let work_of_some = work_to_decode_holding_every_retry(RETRIED_FILTERS);
        let work_of_twice_as_many = work_to_decode_holding_every_retry(2 * RETRIED_FILTERS);

        assert!(
            work_of_twice_as_many * 2 <= work_of_some * 5,
            "{work_of_some} units for {RETRIED_FILTERS} retried filters, {work_of_twice_as_many} for twice as many"
        );
    }

    #[test]
    fn decoding_a_failed_attempt_again_for_a_retry_is_charged_like_any_decoding() {
        const FILTERS: usize = 12;
        const FAILED_ATTEMPT_BYTES: usize = 256 * 1024;
        const BYTES_DECODED_FOR_A_WORK_UNIT: u64 = 256;
        let mut layers = vec![b"payload at the bottom".to_vec()];
        for _ in 0..FILTERS {
            let inner = layers.last().unwrap();
            layers.push(stored_blocks_of(FAILED_ATTEMPT_BYTES, &zlib(inner)));
        }
        let stream = layers.pop().unwrap();
        let decoded_once: usize = layers.iter().map(Vec::len).sum();
        let replayed_at_least = (FILTERS - 1) * FAILED_ATTEMPT_BYTES;
        let work = WorkMeter::unlimited();

        let mut decoding = pipeline(
            held(stream),
            &[Filter::Flate; FILTERS],
            None,
            Reading::First,
            &work,
        )
        .output;
        let mut output = Vec::new();
        while decoding.pull(&mut output).unwrap() {}

        assert!(output == layers[0]);
        let charged = work.spent() * BYTES_DECODED_FOR_A_WORK_UNIT;
        assert!(
            charged
                >= u64::try_from(decoded_once + replayed_at_least).unwrap()
                    - BYTES_DECODED_FOR_A_WORK_UNIT * 64,
            "charged {charged} decoded bytes, for {decoded_once} decoded once and at least {replayed_at_least} decoded again"
        );
    }

    fn blocks_in(zlib: &[u8], decoded_length: usize) -> u64 {
        let mut decompressor = DecompressorOxide::new();
        let mut output = vec![0u8; decoded_length];
        let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
            | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF
            | inflate_flags::TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY;
        let (mut read, mut written, mut blocks) = (0, 0, 1);
        loop {
            let unread = zlib.get(read..).unwrap();
            let (status, taken, made) =
                decompress(&mut decompressor, unread, &mut output, written, flags);
            read += taken;
            written += made;
            if status != TINFLStatus::BlockBoundary {
                return blocks;
            }
            blocks += 1;
        }
    }

    #[test]
    fn a_first_decoding_is_charged_at_the_decoded_rate_for_what_it_reads_and_writes() {
        const BYTES_DECODED_FOR_A_WORK_UNIT: u64 = 256;
        let decoded: Vec<u8> = (0..1u32 << 20)
            .flat_map(|at| format!("{at:x} ").into_bytes())
            .collect();
        let compressed = zlib(&decoded);
        let read_and_written = u64::try_from(decoded.len() + compressed.len()).unwrap();
        let work = WorkMeter::unlimited();

        let mut decoding = pipeline(
            held(compressed.clone()),
            &[Filter::Flate],
            None,
            Reading::First,
            &work,
        )
        .output;
        let mut output = Vec::new();
        while decoding.pull(&mut output).unwrap() {}

        assert!(output == decoded);
        let blocks = WorkMeter::unlimited();
        for _ in 0..blocks_in(&compressed, decoded.len()) {
            blocks.charge_setup(SetupWork::InflatedBlock);
        }
        let least = u64::try_from(decoded.len()).unwrap() / BYTES_DECODED_FOR_A_WORK_UNIT;
        let most = read_and_written.div_ceil(BYTES_DECODED_FOR_A_WORK_UNIT) + blocks.spent() + 1;
        assert!(
            work.spent() >= least,
            "charged {} units for {} bytes written, under {least}",
            work.spent(),
            decoded.len()
        );
        assert!(
            work.spent() <= most,
            "charged {} units for {read_and_written} bytes read and written and its blocks, past {most}",
            work.spent()
        );
    }

    #[test]
    fn input_a_stage_reads_is_charged_though_it_decodes_to_nothing() {
        const BYTES_DECODED_FOR_A_WORK_UNIT: u64 = 256;
        let stream = empty_stored_blocks_then_a_line_then(b"");
        let read = u64::try_from(stream.len()).unwrap();
        let work = WorkMeter::unlimited();

        let mut decoding =
            pipeline(held(stream), &[Filter::Flate], None, Reading::First, &work).output;
        let mut output = Vec::new();
        while decoding.pull(&mut output).unwrap() {}

        assert_eq!(output, Vec::<u8>::new());
        let charged = work.spent() * BYTES_DECODED_FOR_A_WORK_UNIT;
        assert!(
            charged + BYTES_DECODED_FOR_A_WORK_UNIT >= read,
            "charged {charged} bytes for {read} bytes read that decoded to nothing"
        );
    }

    #[test]
    fn a_chain_whose_stages_read_again_keeps_no_more_stages_than_its_filters_however_the_retries_nest()
     {
        const FILTERS: usize = 64;
        const MOST_KEPT_BY_ONE_STAGE: u64 = 256 * 1024;
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let payload: Vec<u8> = (0..256 * 1024)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                u8::try_from(state >> 56).unwrap()
            })
            .collect();
        let mut stream = payload.clone();
        for _ in 0..FILTERS {
            stream = after_a_first_line_that_inflates_to_nothing(&zlib(&stream));
        }
        let mut decoding = pipeline(
            held(stream),
            &[Filter::Flate; FILTERS],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        )
        .output;
        let mut output = Vec::new();
        let mut most_kept = decoding.kept_bytes();

        while decoding.pull(&mut output).unwrap() {
            most_kept = most_kept.max(decoding.kept_bytes());
        }

        assert!(output == payload);
        let bound = u64::try_from(FILTERS).unwrap() * MOST_KEPT_BY_ONE_STAGE;
        assert!(
            most_kept <= bound,
            "{most_kept} bytes kept by a chain of {FILTERS} filters, past {bound}"
        );
    }

    #[test]
    fn a_stage_whose_source_built_again_ends_before_the_offset_it_reads_again_from_is_a_read_error()
    {
        let stream = after_a_first_line_that_inflates_to_nothing(&zlib(b"the second line"));
        let built = Rc::new(Cell::new(0u32));
        let first_build = stream.clone();
        let ends_before_the_second_line = stream[..2].to_vec();
        let source: SourceFactory<'static> = {
            let built = Rc::clone(&built);
            Rc::new(move |reading| {
                built.set(built.get() + 1);
                let bytes = if built.get() == 1 {
                    first_build.clone()
                } else {
                    ends_before_the_second_line.clone()
                };
                let length = u64::try_from(bytes.len()).unwrap();
                Box::new(WindowSource::new(
                    Object::held(bytes, WorkMeter::unlimited()),
                    0,
                    length,
                    reading,
                ))
            })
        };
        let mut decoding = pipeline(
            source,
            &[Filter::Flate],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        )
        .output;
        let mut output = Vec::new();

        let pulled = loop {
            match decoding.pull(&mut output) {
                Ok(true) => {}
                ended => break ended,
            }
        };

        assert!(built.get() > 1, "the stage never read again");
        assert!(
            matches!(pulled, Err(InputError::BeyondTheEnd { length: 2, .. })),
            "{pulled:?}, after {} bytes",
            output.len()
        );
    }

    #[test]
    fn nested_flate_retries_read_their_source_again_once_for_each_filter() {
        let payload = b"payload at the bottom".to_vec();
        for filters in [1usize, 4, 16, 24] {
            let mut stream = payload.clone();
            for _ in 0..filters {
                stream = after_a_first_line_that_inflates_to_nothing(&zlib(&stream));
            }
            let built = Rc::new(Cell::new(0));

            let (output, outcomes) = decoded(
                counted(stream, Rc::clone(&built)),
                &vec![Filter::Flate; filters],
            );

            assert!(output == payload, "{filters} filters");
            assert!(
                outcomes
                    .iter()
                    .all(|outcome| *outcome == StageOutcome::Decoded)
            );
            assert!(
                built.get() <= u64::try_from(filters).unwrap() + 1,
                "{filters} filters built their source {} times",
                built.get()
            );
        }
    }
}
