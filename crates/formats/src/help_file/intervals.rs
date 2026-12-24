use std::collections::BTreeMap;
use std::rc::Rc;

use debar_matching::{DecodingWork, WorkMeter};
use debar_platform::input::ObjectBytes;

use crate::byte_store::{Production, StoreError};
use crate::context::ModuleContext;
use crate::decoder_history::{DecoderHistory, HistoryCharged};
use crate::folder_kept::joined;
use crate::help_file::compressed::SectionFrom;
use crate::help_file::section::{FRAME, Section};
use crate::kept_window::KeptWindow;
use crate::limits::Limit;
use crate::lzx::StartsAnLzxFolder;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::solid_blocks::SolidBlockKept;

const HELD_FOR_AN_INTERVAL: u64 = 256;

pub struct Intervals {
    decoded: BTreeMap<u64, Interval>,
    held: Option<HistoryCharged>,
    within_the_solid_blocks: SolidBlockKept,
    kept: u64,
}

struct Interval {
    kept: Option<Rc<dyn ObjectBytes>>,
    kept_at: u64,
    length: u64,
    compressed: Option<ObjectWindow>,
    depends_on_where_it_started: bool,
    translates_calls: bool,
    ended_whole: bool,
}

struct Decoded {
    length: u64,
    compressed: Option<ObjectWindow>,
    depends_on_where_it_started: bool,
    translates_calls: bool,
    ended_whole: bool,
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

impl Intervals {
    pub fn none_yet(context: &ModuleContext) -> Self {
        Self {
            decoded: BTreeMap::new(),
            held: None,
            within_the_solid_blocks: context.keep_a_solid_block(),
            kept: 0,
        }
    }

    pub fn reached(
        &mut self,
        file: &Object<'_>,
        section: &Section,
        from: u64,
        end: u64,
        joined_through: &mut u64,
        context: &ModuleContext,
    ) -> Result<Reached, ModuleError> {
        let interval_bytes = section.interval_bytes();
        let last = interval_of(end.saturating_sub(1), interval_bytes);
        let first = (*joined_through).max(from);
        if let Err(limit) = self.decoded_through(file, section, first, last, context)? {
            return Ok(Reached::LeftOutUnder(limit));
        }
        for at in first..=last {
            if at > from
                && at > *joined_through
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
        if !(before.ended_whole && !next.depends_on_where_it_started && ends_where_the_next_starts)
        {
            return Some(Because::TheTableDisagrees);
        }
        (before.translates_calls || next.translates_calls).then_some(Because::CallsAreTranslated)
    }

    pub fn decoded_through(
        &mut self,
        file: &Object<'_>,
        section: &Section,
        first: u64,
        last: u64,
        context: &ModuleContext,
    ) -> Result<Result<(), Limit>, ModuleError> {
        let mut production = None;
        let mut decoded = Vec::new();
        let mut ended = Ok(Ok(()));
        for at in first..=last {
            if let Some(earlier) = self.decoded.get(&at) {
                if earlier.length < section.interval_bytes() {
                    break;
                }
                continue;
            }
            if let Err(limit) = self.room_for_one_more(context) {
                ended = Ok(Err(limit));
                break;
            }
            let production = match &mut production {
                Some(production) => production,
                none => none.insert(context.produce()?),
            };
            match self.interval(file, section, at, production.as_mut()) {
                Ok(Ok(interval)) => {
                    let broken = interval.length < section.interval_bytes();
                    decoded.push((at, interval));
                    if broken {
                        break;
                    }
                }
                Ok(Err(limit)) => {
                    ended = Ok(Err(limit));
                    break;
                }
                Err(error) => {
                    ended = Err(error);
                    break;
                }
            }
        }
        if let Some(production) = production {
            self.keep(decoded, &production.finished());
        }
        ended
    }

    fn keep(&mut self, decoded: Vec<(u64, Decoded)>, kept: &Rc<dyn ObjectBytes>) {
        let mut kept_at = 0;
        for (at, interval) in decoded {
            self.kept = self.kept.saturating_add(interval.length);
            self.decoded.insert(
                at,
                Interval {
                    kept: Some(Rc::clone(kept)),
                    kept_at,
                    length: interval.length,
                    compressed: interval.compressed,
                    depends_on_where_it_started: interval.depends_on_where_it_started,
                    translates_calls: interval.translates_calls,
                    ended_whole: interval.ended_whole,
                },
            );
            kept_at = kept_at.saturating_add(interval.length);
        }
        self.within_the_solid_blocks.give_back_beyond(self.kept);
    }

    fn room_for_one_more(&mut self, context: &ModuleContext) -> Result<(), Limit> {
        let memory = context.decoder_memory();
        if let Some(held) = &mut self.held {
            return memory.charged_more(held, HELD_FOR_AN_INTERVAL);
        }
        self.held = Some(memory.charged(HELD_FOR_AN_INTERVAL)?);
        Ok(())
    }

    fn interval(
        &mut self,
        file: &Object<'_>,
        section: &Section,
        at: u64,
        production: &mut dyn Production,
    ) -> Result<Result<Decoded, Limit>, ModuleError> {
        let nothing = Decoded {
            length: 0,
            compressed: None,
            depends_on_where_it_started: false,
            translates_calls: false,
            ended_whole: false,
        };
        let Some(compressed_at) = section.compressed_at(file, at)? else {
            return Ok(Ok(nothing));
        };
        let start = SectionFrom::of(section, compressed_at, None);
        let whole_window = match DecoderHistory::held_alone(start.window_bytes()) {
            Ok(whole_window) => whole_window,
            Err(limit) => return Ok(Err(limit)),
        };
        file.charge_decoding(DecodingWork::LzxFolderOpened)?;
        let Some(mut frames) = start.frames(file, 0, whole_window) else {
            return Ok(Ok(nothing));
        };
        let mut length = 0u64;
        let mut used = 0;
        for _ in 0..section.interval_frames.get() {
            let Some(frame) = frames.next_frame()? else {
                break;
            };
            let bytes = frames.decoded(frame).unwrap_or_default();
            if let Err(limit) = self.within_the_solid_blocks.reserve(FRAME) {
                return Ok(Err(limit));
            }
            match production.write(bytes) {
                Ok(()) => {}
                Err(StoreError::Refused(limit)) => return Ok(Err(limit)),
                Err(fault) => return Err(fault.into()),
            }
            length = length.saturating_add(bytes.length());
            used = frames.compressed_bytes_used();
        }
        Ok(Ok(Decoded {
            length,
            compressed: Some(ObjectWindow {
                offset: compressed_at,
                length: used.min(file.length().saturating_sub(compressed_at)),
            }),
            depends_on_where_it_started: frames.depends_on_where_it_started(),
            translates_calls: frames.translates_calls(),
            ended_whole: length == section.interval_bytes() && !frames.went_past_the_input(),
        }))
    }

    pub fn whole_run_from(
        &self,
        section: &Section,
        offset: u64,
        end: u64,
        work: &WorkMeter,
    ) -> Option<(Rc<dyn ObjectBytes>, u64)> {
        let interval_bytes = section.interval_bytes();
        let mut windows: Vec<(Rc<dyn ObjectBytes>, u64, u64)> = Vec::new();
        let mut at = offset;
        while at < end {
            let interval = interval_of(at, interval_bytes);
            let within = at.saturating_sub(interval.saturating_mul(interval_bytes));
            let Some(found) = self.decoded.get(&interval) else {
                break;
            };
            let Some(kept) = &found.kept else {
                break;
            };
            let length = found
                .length
                .saturating_sub(within)
                .min(end.saturating_sub(at));
            if length == 0 {
                break;
            }
            let kept_at = found.kept_at.saturating_add(within);
            match windows.last_mut() {
                Some((before, starts, taken))
                    if Rc::ptr_eq(before, kept) && starts.saturating_add(*taken) == kept_at =>
                {
                    *taken = taken.saturating_add(length);
                }
                _ => windows.push((Rc::clone(kept), kept_at, length)),
            }
            at = at.saturating_add(length);
            if within.saturating_add(length) < interval_bytes {
                break;
            }
        }
        work.charge_decoding(DecodingWork::KeptStretchesJoined {
            stretches: u64::try_from(windows.len()).unwrap_or(u64::MAX),
        });
        let windows: Vec<KeptWindow> = windows
            .iter()
            .filter_map(|(kept, starts, length)| KeptWindow::of(kept, *starts, *length))
            .collect();
        (at > offset).then(|| (joined(windows), at.saturating_sub(offset)))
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
