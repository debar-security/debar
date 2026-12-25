use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{ContentOwed, DecodedRun, DecodingEnd, ReadFrom, WhereItLies};
use crate::binhex::between_streams::{NOTICE, NoticeLookedFor, is_blank};
use crate::binhex::characters::{Characters, HeldText, Reading, Stop, is_a_character};
use crate::binhex::stream_layout::{
    CHECK_BYTES, Checks, HEADER_BYTES_BESIDE_THE_NAME, Header, holds_its_check,
};
use crate::byte_store::{Production, released_unfinished, write_within};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

const DECODED_AT_ONCE: usize = 4096;
const CHARACTERS_LOOKED_AT: u32 = 64;
const ONE_OTHER_AMONG: u32 = 8;
const UNITS_FOR_AN_OPENING_TRIED: u64 = 27;
const UNITS_FOR_A_STREAM_WITHOUT_A_HEADER: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fork {
    Data,
    Resource,
}

enum Step<'o> {
    Between,
    Fork(Box<Stream<'o>>, Fork),
    BehindTheForks(Box<Stream<'o>>),
    WithoutAHeader(Box<Stream<'o>>),
    Finished,
}

struct Stream<'o> {
    characters: Characters<'o>,
    starts_at: u64,
    block: Vec<u8>,
    stopped: Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenedBy {
    WhatANoticeAnnounces,
    AnotherCharacterWhereOneMayOpen,
    AColonBehindABlank,
    TheColonThatClosedAStream,
    AColonBehindAnything,
}

impl OpenedBy {
    fn starts_a_damaged_stream(
        self,
        text: &mut HeldText<'_>,
        opened_at: u64,
        decoded: usize,
        stopped: Stop,
    ) -> Result<bool, InputError> {
        let shows_it_decoded = match self {
            Self::WhatANoticeAnnounces => true,
            Self::AnotherCharacterWhereOneMayOpen | Self::TheColonThatClosedAStream => {
                decoded >= HEADER_BYTES_BESIDE_THE_NAME
            }
            Self::AColonBehindABlank => {
                decoded >= HEADER_BYTES_BESIDE_THE_NAME || decoded > 0 && stopped == Stop::AtTheEnd
            }
            Self::AColonBehindAnything => false,
        };
        Ok(shows_it_decoded
            || self != Self::AnotherCharacterWhereOneMayOpen
                && is_no_colon_before_another(text, opened_at)?
                && looks_like_a_stream(text, opened_at.saturating_add(1), Colons::AreRare)?
                    == LooksLike::AStream)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Opening {
    at: u64,
    is: OpenedBy,
}

impl Opening {
    const fn where_to_look_next(self) -> u64 {
        match self.is {
            OpenedBy::AnotherCharacterWhereOneMayOpen => self.at,
            _ => self.at.saturating_add(1),
        }
    }
}

struct KnownStream {
    header: Header,
    checks: Checks,
    run: DecodedRun,
}

pub struct StreamsAsTheFormatDefines<'o> {
    object: Object<'o>,
    text: Option<HeldText<'o>>,
    known: Option<KnownStream>,
    text_from: u64,
    looked_from: u64,
    a_stream_may_open_here: bool,
    a_stream_closed_at: Option<u64>,
    step: Step<'o>,
}

impl Stream<'_> {
    fn decode_until(&mut self, at_least: usize) -> Result<usize, InputError> {
        let already = self.block.len();
        if self.stopped == Stop::EnoughDecoded {
            self.stopped = self.characters.decode_until(&mut self.block, at_least)?;
        }
        Ok(already)
    }

    fn decode_on(&mut self, checks: Option<&mut Checks>) -> Result<(), InputError> {
        let already = self.decode_until(DECODED_AT_ONCE)?;
        if let Some(checks) = checks {
            let decoded = self.block.get(already..).unwrap_or_default();
            self.characters.checked(decoded)?;
            checks.read_on(decoded);
        }
        Ok(())
    }

    fn has_no_more(&self) -> bool {
        self.block.is_empty() && self.stopped != Stop::EnoughDecoded
    }

    fn text_decoded(&self) -> ObjectWindow {
        ObjectWindow {
            offset: self.starts_at,
            length: self.characters.at().saturating_sub(self.starts_at),
        }
    }

    fn header(&mut self) -> Result<Option<Header>, InputError> {
        self.decode_until(1)?;
        let Some(length) = Header::length_at_the_start_of(&self.block) else {
            return Ok(None);
        };
        self.decode_until(length)?;
        Ok(Header::at_the_start_of(&self.block).filter(|header| {
            (header.length > HEADER_BYTES_BESIDE_THE_NAME || header.names_a_fork())
                && holds_its_check(self.block.get(..header.length).unwrap_or_default())
        }))
    }
}

struct Taken {
    owed: ContentOwed,
    production: Box<dyn Production>,
    most_written: u64,
}

impl Taken {
    fn started(context: &ModuleContext) -> Result<Self, ModuleError> {
        Ok(Self {
            owed: context.content_owed(),
            production: context.produce()?,
            most_written: context
                .room_to_decode()
                .map_or(u64::MAX, |room| room.saturating_add(1)),
        })
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        Ok(write_within(
            self.production.as_mut(),
            bytes,
            self.most_written,
        )?)
    }

    fn handed_on<'o>(
        self,
        from: ReadFrom,
        ended: DecodingEnd,
        context: &mut ModuleContext,
    ) -> Option<ModuleOutput<'o>> {
        let length = self.production.length();
        if length == 0 {
            self.owed.was_never_of_this_format("a fork of no bytes");
            released_unfinished(self.production);
            return None;
        }
        if length >= self.most_written
            && let Err(limit) = context.admit_a_part(length)
        {
            context.left_out_under(limit).settles(self.owed);
            released_unfinished(self.production);
            return None;
        }
        Some(self.owed.handed_on_as(Part {
            bytes: PartBytes::Decoded {
                kept: self.production.finished(),
                from,
                ended,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::DebarAlone,
            },
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LooksLike {
    AStream,
    TheStartOfOne,
    OtherText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Colons {
    AreRare,
    MayFollow,
}

fn is_no_colon_before_another(text: &mut HeldText<'_>, opened_at: u64) -> Result<bool, InputError> {
    let mut is_a_colon = false;
    text.position_from(opened_at.saturating_add(1), |byte| {
        is_a_colon = byte == b':';
        !byte.is_ascii_whitespace()
    })?;
    Ok(!is_a_colon)
}

fn looks_like_a_stream(
    text: &mut HeldText<'_>,
    from: u64,
    colons: Colons,
) -> Result<LooksLike, InputError> {
    let mut looked_at = 0u32;
    let mut others = 0u32;
    text.position_from(from, |byte| {
        if !byte.is_ascii_whitespace() {
            looked_at = looked_at.saturating_add(1);
            let belongs = is_a_character(byte) || byte == b':' && colons == Colons::MayFollow;
            others = others.saturating_add(u32::from(!belongs));
        }
        looked_at >= CHARACTERS_LOOKED_AT
    })?;
    Ok(if others.saturating_mul(ONE_OTHER_AMONG) > looked_at {
        LooksLike::OtherText
    } else if looked_at < CHARACTERS_LOOKED_AT {
        LooksLike::TheStartOfOne
    } else {
        LooksLike::AStream
    })
}

fn counts_as_read(window: ObjectWindow, context: &ModuleContext) {
    if let Some(accounts) = context.accounts() {
        accounts.scanned_window(window);
    }
}

impl<'o> StreamsAsTheFormatDefines<'o> {
    pub fn opened(object: Object<'o>, context: &ModuleContext) -> Result<Self, ModuleError> {
        let notice_bytes = u64::try_from(NOTICE.len()).unwrap_or(u64::MAX);
        let starts_with_the_notice =
            read_within(&object, 0, notice_bytes)?.is_some_and(|start| start.as_slice() == NOTICE);
        let text_from = if starts_with_the_notice {
            notice_bytes
        } else {
            0
        };
        counts_as_read(
            ObjectWindow {
                offset: 0,
                length: text_from,
            },
            context,
        );
        Ok(Self {
            text: Some(HeldText::of(object.clone())),
            object,
            known: None,
            text_from,
            looked_from: text_from,
            a_stream_may_open_here: true,
            a_stream_closed_at: None,
            step: Step::Between,
        })
    }

    fn next_opening(&mut self, text: &mut HeldText<'o>) -> Result<Option<Opening>, InputError> {
        loop {
            if std::mem::take(&mut self.a_stream_may_open_here) {
                let mut is_a_colon = false;
                let at = text.position_from(self.looked_from, |byte| {
                    is_a_colon = byte == b':';
                    !byte.is_ascii_whitespace()
                })?;
                let Some(at) = at else {
                    return Ok(None);
                };
                let is = match looks_like_a_stream(text, at.saturating_add(1), Colons::MayFollow)? {
                    LooksLike::AStream => OpenedBy::WhatANoticeAnnounces,
                    LooksLike::TheStartOfOne if is_a_colon => OpenedBy::WhatANoticeAnnounces,
                    _ if is_a_colon => OpenedBy::AColonBehindABlank,
                    _ => OpenedBy::AnotherCharacterWhereOneMayOpen,
                };
                return Ok(Some(Opening { at, is }));
            }
            let mut follows_a_blank = false;
            let mut is_a_colon = false;
            let mut notice = NoticeLookedFor::default();
            let found = text.position_from(self.looked_from, |byte| {
                is_a_colon = byte == b':';
                if is_a_colon || notice.ends_with(byte) {
                    return true;
                }
                follows_a_blank = byte.is_ascii_whitespace();
                false
            })?;
            let Some(at) = found else {
                return Ok(None);
            };
            if is_a_colon {
                return Ok(Some(Opening {
                    at,
                    is: if self.a_stream_closed_at == Some(at) {
                        OpenedBy::TheColonThatClosedAStream
                    } else if follows_a_blank {
                        OpenedBy::AColonBehindABlank
                    } else {
                        OpenedBy::AColonBehindAnything
                    },
                }));
            }
            self.looked_from = at.saturating_add(1);
            self.a_stream_may_open_here = true;
        }
    }

    fn look_for_a_stream(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(mut text) = self.text.take() else {
            self.step = Step::Finished;
            return Ok(None);
        };
        let Some(opening) = self.next_opening(&mut text)? else {
            self.step = Step::Finished;
            return self.text_up_to(self.object.length(), context);
        };
        let starts_at = opening.at;
        let mut stream = Stream {
            characters: Characters::from(
                text,
                starts_at.saturating_add(1),
                Reading::AsTheFormatDefines,
            ),
            starts_at,
            block: Vec::new(),
            stopped: Stop::EnoughDecoded,
        };
        self.object
            .work()
            .charge_within_the_budget(UNITS_FOR_AN_OPENING_TRIED)?;
        let header = stream.header()?;
        if header.is_none()
            && stream.stopped == Stop::AtNoCharacter
            && stream.block.len() < HEADER_BYTES_BESIDE_THE_NAME
        {
            stream.characters.take_the_next_for_a_damaged_one();
            stream.stopped = Stop::EnoughDecoded;
            stream.decode_until(HEADER_BYTES_BESIDE_THE_NAME)?;
        }
        if header.is_none() {
            let (decoded, stopped) = (stream.block.len(), stream.stopped);
            let text = stream.characters.text();
            if !opening
                .is
                .starts_a_damaged_stream(text, starts_at, decoded, stopped)?
            {
                self.looked_from = opening.where_to_look_next();
                self.text = Some(stream.characters.into_text());
                return Ok(None);
            }
        }
        let mut stream = Box::new(stream);
        self.step = match header {
            Some(header) => {
                let mut checks = Checks::of(header);
                stream.characters.checked(&stream.block)?;
                checks.read_on(&stream.block);
                stream.block.drain(..header.length);
                let run = context.decoded_run(header.stream_bytes());
                run.is_free(
                    ObjectWindow {
                        offset: 0,
                        length: header.data_window().offset,
                    },
                    "the header names the forks and their lengths",
                );
                self.known = Some(KnownStream {
                    header,
                    checks,
                    run,
                });
                Step::Fork(stream, Fork::Data)
            }
            None => Step::WithoutAHeader(stream),
        };
        self.text_up_to(starts_at, context)
    }

    fn text_up_to(
        &mut self,
        end: u64,
        context: &ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let window = ObjectWindow {
            offset: self.text_from,
            length: end.saturating_sub(self.text_from),
        };
        self.text_from = end;
        if window.length <= LARGEST_OBJECT_LEFT_UNSCANNED || is_blank(&self.object, window)? {
            counts_as_read(window, context);
            return Ok(None);
        }
        Ok(Some(ModuleOutput::Part(Part {
            bytes: PartBytes::Window {
                offset: window.offset,
                length: window.length,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::DebarAlone,
            },
        })))
    }

    fn fork(
        &mut self,
        mut stream: Box<Stream<'o>>,
        fork: Fork,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(known) = &mut self.known else {
            return Ok(None);
        };
        let window = match fork {
            Fork::Data => known.header.data_window(),
            Fork::Resource => known.header.resource_window(),
        };
        let mut taken = Taken::started(context)?;
        let mut left = window.length;
        while left > 0 && !stream.has_no_more() {
            stream.decode_on(Some(&mut known.checks))?;
            let length = usize::try_from(left)
                .unwrap_or(usize::MAX)
                .min(stream.block.len());
            taken.write(stream.block.get(..length).unwrap_or_default())?;
            stream.block.drain(..length);
            left = left.saturating_sub(u64::try_from(length).unwrap_or(u64::MAX));
        }
        let mut check_left = CHECK_BYTES;
        while left == 0 && check_left > 0 && !stream.has_no_more() {
            stream.decode_on(Some(&mut known.checks))?;
            let skipped = stream
                .block
                .len()
                .min(usize::try_from(check_left).unwrap_or(0));
            stream.block.drain(..skipped);
            check_left = check_left.saturating_sub(u64::try_from(skipped).unwrap_or(u64::MAX));
        }
        known.run.is_free(
            ObjectWindow {
                offset: window.end(),
                length: CHECK_BYTES,
            },
            "a check of two bytes follows a fork",
        );
        let ended = if left > 0 {
            DecodingEnd::BeforeIt
        } else {
            DecodingEnd::WhereTheFormatEndsIt
        };
        let decoded = window.length.saturating_sub(left);
        if decoded <= LARGEST_OBJECT_LEFT_UNSCANNED || decoded >= taken.most_written {
            known.run.is_free(
                ObjectWindow {
                    offset: window.offset,
                    length: decoded,
                },
                "a fork this short is no object to scan, and one too large is named",
            );
        }
        let from = ReadFrom::ARun {
            run: known.run.clone(),
            window: ObjectWindow {
                offset: window.offset,
                length: decoded,
            },
        };
        let output = taken.handed_on(from, ended, context);
        if left > 0 || check_left > 0 {
            self.stream_ended(&stream, DecodingEnd::BeforeIt, context);
            self.go_on_after(*stream);
        } else {
            self.step = match fork {
                Fork::Data => Step::Fork(stream, Fork::Resource),
                Fork::Resource => Step::BehindTheForks(stream),
            };
        }
        Ok(output)
    }

    fn behind_the_forks(
        &mut self,
        mut stream: Box<Stream<'o>>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let mut taken = Taken::started(context)?;
        let mut holds_only_zeros = true;
        while !stream.has_no_more() {
            stream.decode_on(None)?;
            stream.characters.checked(&stream.block)?;
            holds_only_zeros &= stream.block.iter().all(|byte| *byte == 0);
            taken.write(&stream.block)?;
            stream.block.clear();
        }
        let is_short = taken.production.length() <= LARGEST_OBJECT_LEFT_UNSCANNED;
        self.stream_ended(&stream, DecodingEnd::WhereTheFormatEndsIt, context);
        if !holds_only_zeros {
            context.reached_silently(Limit::DamagedStructure);
        }
        self.a_stream_may_open_here = stream.stopped == Stop::AtNoCharacter;
        self.go_on_after(*stream);
        if holds_only_zeros || is_short {
            taken
                .owed
                .was_never_of_this_format("a few bytes or zeros behind the forks");
            released_unfinished(taken.production);
            return Ok(None);
        }
        Ok(taken.handed_on(
            ReadFrom::BytesOtherPartsHold,
            DecodingEnd::WhereTheFormatEndsIt,
            context,
        ))
    }

    fn without_a_header(
        &mut self,
        mut stream: Box<Stream<'o>>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        self.object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_STREAM_WITHOUT_A_HEADER)?;
        let mut taken = Taken::started(context)?;
        while !stream.has_no_more() {
            stream.decode_on(None)?;
            taken.write(&stream.block)?;
            stream.block.clear();
        }
        context.reached_silently(Limit::DamagedStructure);
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(stream.text_decoded());
        self.go_on_after(*stream);
        Ok(taken.handed_on(
            ReadFrom::TheObject(Box::new(lies)),
            DecodingEnd::WhereTheFormatEndsIt,
            context,
        ))
    }

    fn stream_ended(
        &mut self,
        stream: &Stream<'o>,
        ended: DecodingEnd,
        context: &mut ModuleContext,
    ) {
        let Some(known) = self.known.take() else {
            return;
        };
        if ended == DecodingEnd::BeforeIt || known.checks.one_failed() {
            context.reached_silently(Limit::DamagedStructure);
        }
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(stream.text_decoded());
        known.run.was_decoded_from(lies, ended);
    }

    fn go_on_after(&mut self, stream: Stream<'o>) {
        let is_closed = stream.stopped == Stop::AtAColon;
        self.text_from = stream.characters.at().saturating_add(u64::from(is_closed));
        self.looked_from = stream.characters.at();
        self.a_stream_closed_at = is_closed.then_some(self.looked_from);
        self.text = Some(stream.characters.into_text());
        self.step = Step::Between;
    }
}

impl<'o> PartSource<'o> for StreamsAsTheFormatDefines<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = match std::mem::replace(&mut self.step, Step::Between) {
                Step::Between => self.look_for_a_stream(context)?,
                Step::Fork(stream, fork) => self.fork(stream, fork, context)?,
                Step::BehindTheForks(stream) => self.behind_the_forks(stream, context)?,
                Step::WithoutAHeader(stream) => self.without_a_header(stream, context)?,
                Step::Finished => {
                    self.step = Step::Finished;
                    return Ok(None);
                }
            };
            if output.is_some() {
                return Ok(output);
            }
        }
    }
}
