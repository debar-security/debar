use std::rc::Rc;

use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::ModuleContext;
use crate::decoder_history::DecoderHistory;
use crate::held_bytes::ChargedRoom;
use crate::help_file::compressed::{CompressedFrom, SectionFrom};
use crate::help_file::intervals::{Because, Intervals, Reached, interval_of};
use crate::help_file::section::{FRAME, Section, StartsAt};
use crate::limits::Limit;
use crate::lzx::{FileKept, LZX_DECODER_HELD_BYTES, LzxFolder, LzxFrames, StartsAnLzxFolder};
use crate::module::ModuleError;
use crate::object::Object;

pub struct SectionReading<'o> {
    pub section: Section,
    pub intervals: Intervals<'o>,
    from_the_beginning: Option<Box<LzxFolder<'o, SectionFrom>>>,
    left_out_from_the_beginning: Option<Box<LzxFolder<'o, SectionFrom>>>,
    decoder: Option<Decoder<'o>>,
}

struct Decoder<'o> {
    started: Started,
    starts_at: u64,
    length: u64,
    position: u64,
    frames_asked_for: u64,
    replayed: Option<Box<ReplayHeld<'o>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Started {
    AtAnInterval {
        interval: u64,
        compressed_at: u64,
        joined_through: u64,
    },
    AtTheBeginning,
    WhereNothingIsRead,
}

struct ReplayHeld<'o> {
    replay: Replay<'o>,
    _state_charged: ChargedRoom,
}

struct Replay<'o> {
    frames: LzxFrames<'o, CompressedFrom>,
    decoded: u64,
    last_frame: usize,
    failed: bool,
    whole: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadBy {
    EachIntervalAlone,
    OneDecoderFromTheBeginning,
    TheReferenceAlone,
}

pub enum MemberRead {
    Bytes {
        bytes: Rc<dyn ObjectBytes>,
        length: u64,
        read_by: ReadBy,
        whole: bool,
        cut: bool,
    },
    Nothing,
    LeftOutUnder(Limit),
}

#[derive(Debug, Clone, Copy)]
struct Asked {
    offset: u64,
    scanned_end: u64,
}

enum DecodedTo {
    Emitted {
        bytes: Option<Rc<dyn ObjectBytes>>,
        read_by: ReadBy,
        end: u64,
        whole: bool,
    },
    HadEndedBefore,
    LeftOutUnder(Limit),
}

impl<'o> SectionReading<'o> {
    pub fn of(section: Section, context: &ModuleContext) -> Self {
        Self {
            section,
            intervals: Intervals::none_yet(context),
            from_the_beginning: None,
            left_out_from_the_beginning: None,
            decoder: None,
        }
    }

    pub fn member(
        &mut self,
        file: &Object<'o>,
        offset: u64,
        length: u64,
        room: u64,
        context: &ModuleContext,
    ) -> Result<MemberRead, ModuleError> {
        loop {
            let kept = self
                .decoder
                .take()
                .filter(|decoder| decoder.position <= offset);
            let mut decoder = match kept {
                Some(decoder) => decoder,
                None => match self.started(file, offset)? {
                    (Some(decoder), false) => decoder,
                    (decoder, _) => {
                        self.decoder = decoder;
                        return Ok(MemberRead::Nothing);
                    }
                },
            };
            if offset > decoder.length || decoder.started == Started::WhereNothingIsRead {
                self.decoder = Some(decoder);
                return Ok(MemberRead::Nothing);
            }
            let without_an_end = decoder.length == decoder.starts_at;
            if offset == decoder.length && !without_an_end {
                return Ok(MemberRead::Nothing);
            }
            let declared_end = offset.saturating_add(length);
            let end = declared_end.min(if without_an_end {
                offset.saturating_add(1)
            } else {
                decoder.length
            });
            let asked = Asked {
                offset,
                scanned_end: end.min(offset.saturating_add(room)),
            };
            let outcome = self.decoded_to(file, &mut decoder, asked, context)?;
            let (bytes, read_by, emitted_end, whole) = match outcome {
                DecodedTo::HadEndedBefore => continue,
                DecodedTo::LeftOutUnder(limit) => return Ok(MemberRead::LeftOutUnder(limit)),
                DecodedTo::Emitted {
                    bytes,
                    read_by,
                    end,
                    whole,
                } => (bytes, read_by, end, whole),
            };
            let reached = emitted_end == asked.scanned_end;
            if reached && (end == declared_end || without_an_end) {
                decoder.position = end;
                decoder.frames_asked_for = end
                    .checked_div(FRAME)
                    .unwrap_or(0)
                    .saturating_add(1)
                    .min(decoder.length.div_ceil(FRAME));
                self.decoder = Some(decoder);
            }
            return Ok(match bytes {
                Some(bytes) => MemberRead::Bytes {
                    bytes,
                    length: emitted_end.saturating_sub(offset),
                    read_by,
                    whole: whole && reached && (end == declared_end || asked.scanned_end < end),
                    cut: reached && asked.scanned_end < end,
                },
                None => MemberRead::Nothing,
            });
        }
    }

    fn started(
        &mut self,
        file: &Object<'o>,
        offset: u64,
    ) -> Result<(Option<Decoder<'o>>, bool), InputError> {
        let (started, length, position, member_lost) = match self.section.starts_at(file, offset)? {
            StartsAt::Nowhere => return Ok((None, true)),
            StartsAt::Entry {
                position,
                length,
                compressed_at,
            } => {
                let interval = interval_of(position, self.section.interval_bytes());
                let started = compressed_at.map_or(Started::WhereNothingIsRead, |compressed_at| {
                    Started::AtAnInterval {
                        interval,
                        compressed_at,
                        joined_through: interval,
                    }
                });
                (started, length, position, false)
            }
            StartsAt::TheBeginning {
                length,
                compressed_at,
                member_lost,
            } => (
                compressed_at.map_or(Started::WhereNothingIsRead, |_| Started::AtTheBeginning),
                length,
                0,
                member_lost,
            ),
        };
        Ok((
            Some(Decoder {
                started,
                starts_at: position,
                length,
                position,
                frames_asked_for: 0,
                replayed: None,
            }),
            member_lost,
        ))
    }

    fn decoded_to(
        &mut self,
        file: &Object<'o>,
        decoder: &mut Decoder<'o>,
        asked: Asked,
        context: &ModuleContext,
    ) -> Result<DecodedTo, ModuleError> {
        let (interval, compressed_at, because) = match &mut decoder.started {
            Started::WhereNothingIsRead => {
                return Ok(DecodedTo::LeftOutUnder(Limit::DamagedStructure));
            }
            Started::AtTheBeginning => {
                return self.decoded_from_the_beginning(file, decoder, asked, context);
            }
            Started::AtAnInterval {
                interval,
                compressed_at,
                joined_through,
            } if decoder.replayed.is_none() => {
                let reached = self.intervals.reached(
                    file,
                    &self.section,
                    *interval,
                    asked.scanned_end,
                    joined_through,
                    context,
                )?;
                match reached {
                    Reached::WhollyDecoded => {
                        return self.kept_by_intervals(asked, asked.scanned_end, file, context);
                    }
                    Reached::FailedAt(end) => {
                        if ended_before(end, decoder.frames_asked_for) {
                            return Ok(DecodedTo::HadEndedBefore);
                        }
                        return self.kept_by_intervals(asked, end, file, context);
                    }
                    Reached::LeftOutUnder(limit) => return Ok(DecodedTo::LeftOutUnder(limit)),
                    Reached::NotJoined(because) => (*interval, *compressed_at, because),
                }
            }
            Started::AtAnInterval {
                interval,
                compressed_at,
                ..
            } => (*interval, *compressed_at, Because::CallsAreTranslated),
        };
        let started_at = interval.saturating_mul(self.section.interval_bytes());
        let replay = if let Some(replay) = decoder.replayed.take() {
            replay
        } else {
            let Some(state_charged) = context
                .regenerated_reading()
                .room_for(LZX_DECODER_HELD_BYTES)
            else {
                return Ok(DecodedTo::LeftOutUnder(Limit::RegeneratedReadingMemory));
            };
            let window = match context.history(self.section.window.bytes()) {
                Ok(window) => window,
                Err(limit) => return Ok(DecodedTo::LeftOutUnder(limit)),
            };
            let length = decoder.length.saturating_sub(started_at);
            match Replay::starting(file, &self.section, compressed_at, length, window)? {
                Some(replay) => Box::new(ReplayHeld {
                    replay,
                    _state_charged: state_charged,
                }),
                None => return Ok(DecodedTo::LeftOutUnder(Limit::DamagedStructure)),
            }
        };
        let replay = &mut decoder.replayed.insert(replay).replay;
        replay.whole = because == Because::CallsAreTranslated;
        replay.decoded_to(started_at, decoder.frames_asked_for, asked, context)
    }

    fn kept_by_intervals(
        &self,
        asked: Asked,
        end: u64,
        file: &Object<'_>,
        context: &ModuleContext,
    ) -> Result<DecodedTo, ModuleError> {
        let end = end.min(asked.scanned_end);
        let run = match self.intervals.whole_run_from(
            asked.offset,
            end,
            &file.work(),
            context.regenerated_reading(),
        )? {
            Ok(run) => run,
            Err(limit) => return Ok(DecodedTo::LeftOutUnder(limit)),
        };
        let length = run.as_ref().map_or(0, |(_, length)| *length);
        Ok(DecodedTo::Emitted {
            bytes: run.map(|(bytes, _)| bytes),
            read_by: ReadBy::EachIntervalAlone,
            end: asked.offset.saturating_add(length),
            whole: true,
        })
    }

    fn decoded_from_the_beginning(
        &mut self,
        file: &Object<'o>,
        decoder: &Decoder<'o>,
        asked: Asked,
        context: &ModuleContext,
    ) -> Result<DecodedTo, ModuleError> {
        let length = asked.scanned_end.saturating_sub(asked.offset);
        let run = match kept_from_the_beginning(
            &mut self.from_the_beginning,
            &self.section,
            file,
            context,
        )? {
            Ok(run) => run,
            Err(limit) => return Ok(DecodedTo::LeftOutUnder(limit)),
        };
        let kept = run.file(asked.offset, length, length, context)?;
        if run
            .ended_at()
            .is_some_and(|end| ended_before(end, decoder.frames_asked_for))
        {
            return Ok(DecodedTo::HadEndedBefore);
        }
        Ok(match kept {
            FileKept::Kept { bytes, whole, .. } => DecodedTo::Emitted {
                end: asked.offset.saturating_add(bytes.length()),
                bytes: Some(bytes),
                read_by: ReadBy::OneDecoderFromTheBeginning,
                whole,
            },
            FileKept::Lost(Limit::DamagedStructure) => DecodedTo::Emitted {
                bytes: None,
                read_by: ReadBy::OneDecoderFromTheBeginning,
                end: asked.offset,
                whole: false,
            },
            FileKept::Lost(limit) => DecodedTo::LeftOutUnder(limit),
        })
    }

    pub fn read_from_the_beginning(
        &mut self,
        file: &Object<'o>,
        offset: u64,
        end: u64,
        context: &ModuleContext,
    ) -> Result<MemberRead, ModuleError> {
        let run = match kept_from_the_beginning(
            &mut self.left_out_from_the_beginning,
            &self.section,
            file,
            context,
        )? {
            Ok(run) => run,
            Err(limit) => return Ok(MemberRead::LeftOutUnder(limit)),
        };
        let length = end.saturating_sub(offset);
        Ok(match run.file(offset, length, length, context)? {
            FileKept::Kept { bytes, whole, .. } => MemberRead::Bytes {
                length: bytes.length(),
                bytes,
                read_by: ReadBy::OneDecoderFromTheBeginning,
                whole,
                cut: false,
            },
            FileKept::Lost(Limit::DamagedStructure) => MemberRead::Nothing,
            FileKept::Lost(limit) => MemberRead::LeftOutUnder(limit),
        })
    }
}

fn kept_from_the_beginning<'r, 'o>(
    run: &'r mut Option<Box<LzxFolder<'o, SectionFrom>>>,
    section: &Section,
    file: &Object<'o>,
    context: &ModuleContext,
) -> Result<Result<&'r mut LzxFolder<'o, SectionFrom>, Limit>, ModuleError> {
    if run.is_none() {
        let Some((compressed_at, length)) = section.beginning(file) else {
            return Ok(Err(Limit::DamagedStructure));
        };
        file.charge_decoding(DecodingWork::LzxFolderOpened)?;
        let start = SectionFrom::of(section, compressed_at, Some(length));
        match LzxFolder::opened(file, start, 0, context) {
            Ok(opened) => *run = opened.map(Box::new),
            Err(limit) => return Ok(Err(limit)),
        }
    }
    Ok(run.as_deref_mut().ok_or(Limit::DamagedStructure))
}

fn ended_before(end: u64, frames_asked_for: u64) -> bool {
    end.checked_div(FRAME).unwrap_or(0) < frames_asked_for
}

impl<'o> Replay<'o> {
    fn starting(
        file: &Object<'o>,
        section: &Section,
        compressed_at: u64,
        length: u64,
        window: DecoderHistory,
    ) -> Result<Option<Self>, InputError> {
        file.charge_decoding(DecodingWork::LzxFolderOpened)?;
        let start = SectionFrom::of(section, compressed_at, Some(length));
        Ok(start.frames(file, u64::MAX, window).map(|frames| Self {
            frames,
            decoded: 0,
            last_frame: 0,
            failed: false,
            whole: true,
        }))
    }

    fn one_more_frame(&mut self) -> Result<bool, InputError> {
        if self.failed {
            return Ok(false);
        }
        match self.frames.next_frame()? {
            Some(length) => {
                self.last_frame = length;
                self.decoded = self
                    .decoded
                    .saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
            }
            None => self.failed = true,
        }
        Ok(!self.failed)
    }

    fn decoded_to(
        &mut self,
        started_at: u64,
        frames_asked_for: u64,
        asked: Asked,
        context: &ModuleContext,
    ) -> Result<DecodedTo, ModuleError> {
        let asked_before = frames_asked_for.saturating_mul(FRAME);
        while started_at.saturating_add(self.decoded) < asked_before {
            if !self.one_more_frame()? {
                let whole = self.decoded.is_multiple_of(FRAME);
                if whole {
                    return Ok(DecodedTo::HadEndedBefore);
                }
                break;
            }
        }
        let mut production = context.produce()?;
        let mut at = asked.offset;
        while at < asked.scanned_end {
            let decoded_end = started_at.saturating_add(self.decoded);
            if at >= decoded_end {
                if !self.one_more_frame()? {
                    break;
                }
                continue;
            }
            let end = decoded_end.min(asked.scanned_end);
            let from_the_end = |offset: u64| {
                self.last_frame.saturating_sub(
                    usize::try_from(decoded_end.saturating_sub(offset)).unwrap_or(usize::MAX),
                )
            };
            let bytes = self
                .frames
                .decoded(self.last_frame)
                .and_then(|frame| frame.get(from_the_end(at)..from_the_end(end)))
                .unwrap_or_default();
            production.write(bytes)?;
            at = end;
        }
        let emitted = production.length();
        Ok(DecodedTo::Emitted {
            bytes: (emitted > 0).then(|| production.finished()),
            read_by: ReadBy::TheReferenceAlone,
            end: asked.offset.saturating_add(emitted),
            whole: self.whole,
        })
    }
}
