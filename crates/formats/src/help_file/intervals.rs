use std::collections::BTreeMap;
use std::rc::Rc;

use debar_matching::{DecodingWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, StoreError};
use crate::context::ModuleContext;
use crate::decoder_history::{DecoderHistory, HistoryCharged};
use crate::folder_kept::JoinedWindows;
use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::help_file::compressed::{CompressedFrom, SectionFrom};
use crate::help_file::section::{FRAME, Section};
use crate::help_file::stood_aside::{self, StoodAside};
use crate::kept_window::KeptWindow;
use crate::limits::Limit;
use crate::lzx::{LZX_DECODER_HELD_BYTES, LzxFrames, LzxStanding, StartsAnLzxFolder};
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::solid_blocks::SolidBlockKept;

const HELD_FOR_AN_INTERVAL: u64 = 256;
const HELD_FOR_A_STRETCH: u64 = 256;

pub struct Intervals<'o> {
    decoded: BTreeMap<u64, Interval>,
    stretches: BTreeMap<u64, StretchKept>,
    set_aside: Option<SetAside<'o>>,
    stood_aside: StoodAside,
    held: Option<HistoryCharged>,
    within_the_solid_blocks: SolidBlockKept,
    kept: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct Interval {
    length: u64,
    ending: Ending,
    compressed: Option<ObjectWindow>,
    depends_on_where_it_started: bool,
    translates_calls: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Ending {
    #[default]
    NotReached,
    Failed,
    WholeWithBytesPastTheInput,
    Whole,
}

pub type Run = (Rc<dyn ObjectBytes>, u64);

struct StretchKept {
    kept: Rc<dyn ObjectBytes>,
    kept_at: u64,
    length: u64,
}

struct SetAside<'o> {
    decoding: Decoding<'o>,
    _state_charged: ChargedRoom,
}

struct Decoding<'o> {
    interval: u64,
    compressed_at: u64,
    compressed_bytes: u64,
    decoded: u64,
    last_frame: usize,
    frames: Box<LzxFrames<'o, CompressedFrom>>,
}

impl Decoding<'_> {
    fn one_more_frame(&mut self) -> Result<bool, InputError> {
        let Some(frame) = self.frames.next_frame()? else {
            return Ok(false);
        };
        self.last_frame = frame;
        self.decoded = self.decoded.saturating_add(self.last_frame().length());
        Ok(true)
    }

    fn last_frame(&self) -> &[u8] {
        self.frames.decoded(self.last_frame).unwrap_or_default()
    }
}

#[derive(Default)]
struct NewlyKept {
    production: Option<Box<dyn Production>>,
    stretches: Vec<ObjectWindow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Because {
    CallsAreTranslated,
    TheTableDisagrees,
}

pub enum Reached {
    WhollyDecoded,
    FailedAt(u64),
    NotJoined(Because),
    LeftOutUnder(Limit),
}

enum Halt {
    Limit(Limit),
    Module(ModuleError),
}

impl From<Limit> for Halt {
    fn from(limit: Limit) -> Self {
        Self::Limit(limit)
    }
}

impl From<InputError> for Halt {
    fn from(error: InputError) -> Self {
        Self::Module(error.into())
    }
}

impl From<StoreError> for Halt {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Refused(limit) => Self::Limit(limit),
            fault @ StoreError::Fault(_) => Self::Module(fault.into()),
        }
    }
}

impl NewlyKept {
    fn goes_on_at(&self, at: u64) -> bool {
        self.stretches.last().is_some_and(|last| last.end() == at)
    }

    fn add(&mut self, at: u64, bytes: &[u8], context: &ModuleContext) -> Result<(), Halt> {
        let production = match &mut self.production {
            Some(production) => production,
            none => none.insert(context.produce()?),
        };
        production.write(bytes)?;
        let length = bytes.length();
        match self.stretches.last_mut() {
            Some(last) if last.end() == at => last.length = last.length.saturating_add(length),
            _ => self.stretches.push(ObjectWindow { offset: at, length }),
        }
        Ok(())
    }
}

impl<'o> Intervals<'o> {
    pub fn none_yet(context: &ModuleContext) -> Self {
        Self {
            decoded: BTreeMap::new(),
            stretches: BTreeMap::new(),
            set_aside: None,
            stood_aside: StoodAside::default(),
            held: None,
            within_the_solid_blocks: context.keep_a_solid_block(),
            kept: 0,
        }
    }

    pub fn reached(
        &mut self,
        file: &Object<'o>,
        section: &Section,
        from: u64,
        end: u64,
        joined_through: &mut u64,
        context: &ModuleContext,
    ) -> Result<Reached, ModuleError> {
        let interval_bytes = section.interval_bytes();
        let last = interval_of(end.saturating_sub(1), interval_bytes);
        let first = (*joined_through).max(from);
        let start = first.saturating_mul(interval_bytes);
        if let Err(limit) = self.decoded_through(file, section, start, end, context)? {
            return Ok(Reached::LeftOutUnder(limit));
        }
        for at in first..=last {
            file.charge_decoding(DecodingWork::HelpFileIntervalLookedUp)?;
            if at > from
                && let Some(because) = self.does_not_join_the_one_before(at)
            {
                return Ok(Reached::NotJoined(because));
            }
            *joined_through = at;
            let starts = at.saturating_mul(interval_bytes);
            let wanted = end.saturating_sub(starts).min(interval_bytes);
            let length = self.decoded.get(&at).map_or(0, |interval| interval.length);
            if length < wanted {
                return Ok(Reached::FailedAt(starts.saturating_add(length)));
            }
        }
        Ok(Reached::WhollyDecoded)
    }

    fn does_not_join_the_one_before(&self, at: u64) -> Option<Because> {
        let before = at
            .checked_sub(1)
            .and_then(|before| self.decoded.get(&before));
        let (Some(before), Some(next)) = (before, self.decoded.get(&at)) else {
            return Some(Because::TheTableDisagrees);
        };
        let ends_where_the_next_starts = before
            .compressed
            .zip(next.compressed)
            .is_some_and(|(before, next)| before.end() == next.offset);
        if !(before.ending == Ending::Whole
            && !next.depends_on_where_it_started
            && ends_where_the_next_starts)
        {
            return Some(Because::TheTableDisagrees);
        }
        (before.translates_calls || next.translates_calls).then_some(Because::CallsAreTranslated)
    }

    pub fn decoded_through(
        &mut self,
        file: &Object<'o>,
        section: &Section,
        from: u64,
        end: u64,
        context: &ModuleContext,
    ) -> Result<Result<(), Limit>, ModuleError> {
        let mut newly_kept = NewlyKept::default();
        let decoded = self.missing_ones_decoded(file, section, from, end, &mut newly_kept, context);
        self.keep(newly_kept);
        match decoded {
            Ok(()) => Ok(Ok(())),
            Err(Halt::Limit(limit)) => Ok(Err(limit)),
            Err(Halt::Module(error)) => Err(error),
        }
    }

    fn missing_ones_decoded(
        &mut self,
        file: &Object<'o>,
        section: &Section,
        from: u64,
        end: u64,
        newly_kept: &mut NewlyKept,
        context: &ModuleContext,
    ) -> Result<(), Halt> {
        let interval_bytes = section.interval_bytes();
        let mut at = from;
        while at < end {
            file.charge_decoding(DecodingWork::HelpFileIntervalLookedUp)?;
            let interval = interval_of(at, interval_bytes);
            let starts = interval.saturating_mul(interval_bytes);
            let wanted = end.saturating_sub(starts).min(interval_bytes);
            let known = self.decoded.get(&interval).copied().unwrap_or_default();
            let kept_through = starts.saturating_add(known.length);
            if kept_through > at {
                at = self.kept_from(kept_through, end, &file.work(), &mut |_, _| {})?;
                continue;
            }
            if known.ending != Ending::NotReached {
                break;
            }
            let length =
                self.decoded_further(file, section, interval, wanted, newly_kept, context)?;
            if length < wanted {
                break;
            }
            at = starts.saturating_add(length);
        }
        Ok(())
    }

    fn decoded_further(
        &mut self,
        file: &Object<'o>,
        section: &Section,
        interval: u64,
        wanted: u64,
        newly_kept: &mut NewlyKept,
        context: &ModuleContext,
    ) -> Result<u64, Halt> {
        let Some(mut decoding) = self.resumed(file, section, interval, context)? else {
            return Ok(0);
        };
        let mut known = self.decoded.get(&interval).copied().unwrap_or_default();
        while decoding.decoded < known.length && decoding.one_more_frame()? {}
        while decoding.decoded < wanted
            && self.one_more_frame_kept(&mut decoding, &mut known, section, newly_kept, context)?
        {
        }
        known.depends_on_where_it_started = decoding.frames.depends_on_where_it_started();
        known.translates_calls = decoding.frames.translates_calls();
        self.decoded.insert(interval, known);
        if known.ending == Ending::NotReached && decoding.decoded == known.length {
            let state_charged = context
                .regenerated_reading()
                .room_for(LZX_DECODER_HELD_BYTES);
            match state_charged {
                Some(state_charged)
                    if context.count_history(decoding.frames.history_mut()).is_ok() =>
                {
                    self.set_aside = Some(SetAside {
                        decoding,
                        _state_charged: state_charged,
                    });
                }
                _ => self.stands_aside(&decoding, context),
            }
        }
        Ok(known.length)
    }

    fn one_more_frame_kept(
        &mut self,
        decoding: &mut Decoding<'o>,
        known: &mut Interval,
        section: &Section,
        newly_kept: &mut NewlyKept,
        context: &ModuleContext,
    ) -> Result<bool, Halt> {
        let at = decoding.decoded;
        if !decoding.one_more_frame()? {
            known.ending = Ending::Failed;
            return Ok(false);
        }
        self.within_the_solid_blocks.reserve(FRAME)?;
        let place = decoding
            .interval
            .saturating_mul(section.interval_bytes())
            .saturating_add(at);
        if !newly_kept.goes_on_at(place) {
            self.room_for_more(HELD_FOR_A_STRETCH, context)?;
        }
        newly_kept.add(place, decoding.last_frame(), context)?;
        self.kept = self.kept.saturating_add(decoding.last_frame().length());
        known.length = decoding.decoded;
        known.compressed = Some(ObjectWindow {
            offset: decoding.compressed_at,
            length: decoding
                .frames
                .compressed_bytes_used()
                .min(decoding.compressed_bytes),
        });
        if known.length == section.interval_bytes() {
            known.ending = if decoding.frames.went_past_the_input() {
                Ending::WholeWithBytesPastTheInput
            } else {
                Ending::Whole
            };
        }
        self.decoded.insert(decoding.interval, *known);
        Ok(true)
    }

    fn resumed(
        &mut self,
        file: &Object<'o>,
        section: &Section,
        interval: u64,
        context: &ModuleContext,
    ) -> Result<Option<Decoding<'o>>, Halt> {
        if let Some(SetAside { mut decoding, .. }) = self.set_aside.take() {
            decoding.frames.history_mut().counted_alone();
            if decoding.interval == interval {
                decoding.frames.read_on_by(file.clone());
                return Ok(Some(decoding));
            }
            self.stands_aside(&decoding, context);
        }
        file.charge_decoding(DecodingWork::HelpFileIntervalBegun)?;
        let known = self.decoded.get(&interval).copied();
        if known.is_none() {
            self.room_for_more(HELD_FOR_AN_INTERVAL, context)?;
        }
        let standing = self.stood_aside.take(stood_aside::Reached {
            decoded: known.map_or(0, |known| known.length),
            interval,
        });
        let started = match section.compressed_at(file, interval)? {
            Some(compressed_at) => {
                let start = SectionFrom::of(section, compressed_at, None).after(
                    standing
                        .as_ref()
                        .map_or(0, LzxStanding::compressed_bytes_taken),
                );
                let whole_window = DecoderHistory::held_alone(start.window_bytes())?;
                file.charge_decoding(DecodingWork::LzxFolderOpened)?;
                let read_before_up_to = known
                    .and_then(|known| known.compressed)
                    .map_or(0, |compressed| compressed.end());
                start
                    .frames(file, read_before_up_to, whole_window)
                    .map(|frames| (compressed_at, frames))
            }
            None => None,
        };
        let begun = Interval {
            ending: if started.is_none() {
                Ending::Failed
            } else {
                Ending::NotReached
            },
            compressed: started.as_ref().map(|(offset, _)| ObjectWindow {
                offset: *offset,
                length: 0,
            }),
            ..Interval::default()
        };
        self.decoded.entry(interval).or_insert(begun);
        let Some((compressed_at, frames)) = started else {
            return Ok(None);
        };
        let mut decoding = Decoding {
            interval,
            compressed_at,
            compressed_bytes: file.length().saturating_sub(compressed_at),
            decoded: 0,
            last_frame: 0,
            frames: Box::new(frames),
        };
        if let Some(standing) = standing {
            let decoded = known.map_or(0, |known| known.length);
            let wanted = decoding.frames.history_wanted(&standing);
            let ends = interval
                .saturating_mul(section.interval_bytes())
                .saturating_add(decoded);
            let made = self.whole_run_from(
                ends.saturating_sub(wanted),
                ends,
                &file.work(),
                context.regenerated_reading(),
            )??;
            let goes_on = match made.filter(|(_, length)| *length == wanted) {
                Some((made, _)) => decoding
                    .frames
                    .go_on_from(&standing, &Object::kept(made, file.work()))?,
                None => false,
            };
            if !goes_on {
                return self.resumed(file, section, interval, context);
            }
            decoding.decoded = decoded;
        }
        Ok(Some(decoding))
    }

    fn stands_aside(&mut self, decoding: &Decoding<'o>, context: &ModuleContext) {
        if let Some(standing) = decoding.frames.standing() {
            let reached = stood_aside::Reached {
                decoded: decoding.decoded,
                interval: decoding.interval,
            };
            self.stood_aside
                .put(reached, standing, &context.decoder_memory());
        }
    }

    fn keep(&mut self, newly_kept: NewlyKept) {
        if let Some(production) = newly_kept.production {
            let kept = production.finished();
            let mut kept_at = 0;
            for stretch in newly_kept.stretches {
                self.stretches.insert(
                    stretch.offset,
                    StretchKept {
                        kept: Rc::clone(&kept),
                        kept_at,
                        length: stretch.length,
                    },
                );
                kept_at = kept_at.saturating_add(stretch.length);
            }
        }
        self.within_the_solid_blocks.give_back_beyond(self.kept);
    }

    fn room_for_more(&mut self, bytes: u64, context: &ModuleContext) -> Result<(), Limit> {
        let memory = context.decoder_memory();
        let held = self.held.get_or_insert_with(|| memory.nothing_charged());
        if memory.charged_more(held, bytes).is_ok() {
            return Ok(());
        }
        self.stood_aside.give_up_all();
        memory.charged_more(held, bytes)
    }

    fn kept_from(
        &self,
        from: u64,
        end: u64,
        work: &WorkMeter,
        each: &mut dyn FnMut(&StretchKept, ObjectWindow),
    ) -> Result<u64, InputError> {
        let mut at = from;
        while at < end {
            work.charge_decoding_within_the_budget(DecodingWork::HelpFileIntervalLookedUp)?;
            let Some((starts, stretch)) = self.stretches.range(..=at).next_back() else {
                break;
            };
            let within = at.saturating_sub(*starts);
            let length = stretch
                .length
                .saturating_sub(within)
                .min(end.saturating_sub(at));
            if length == 0 {
                break;
            }
            each(
                stretch,
                ObjectWindow {
                    offset: stretch.kept_at.saturating_add(within),
                    length,
                },
            );
            at = at.saturating_add(length);
        }
        Ok(at)
    }

    pub fn whole_run_from(
        &self,
        offset: u64,
        end: u64,
        work: &WorkMeter,
        memory: &BoundedMemory,
    ) -> Result<Result<Option<Run>, Limit>, InputError> {
        let mut windows = JoinedWindows::within(memory);
        let mut every_window_held = Ok(());
        let mut crossed = 0u64;
        let at = self.kept_from(offset, end, work, &mut |stretch, window| {
            crossed = crossed.saturating_add(1);
            if let Some(window) = KeptWindow::of(&stretch.kept, window.offset, window.length)
                && every_window_held.is_ok()
            {
                every_window_held = windows.add(window);
            }
        })?;
        work.charge_decoding_within_the_budget(DecodingWork::KeptStretchesJoined {
            stretches: crossed,
        })?;
        Ok(every_window_held
            .map(|()| (at > offset).then(|| (windows.finished(), at.saturating_sub(offset)))))
    }

    pub fn each_compressed_window(&self, each: &mut dyn FnMut(ObjectWindow)) {
        for interval in self.decoded.values() {
            if let Some(window) = interval.compressed {
                each(window);
            }
        }
    }
}

pub fn interval_of(offset: u64, interval_bytes: u64) -> u64 {
    offset.checked_div(interval_bytes).unwrap_or(0)
}
