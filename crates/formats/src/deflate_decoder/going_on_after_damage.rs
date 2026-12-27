use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;
use flate2::Crc;

use super::{
    DEFLATE_METHOD, DeflateDecoder, DeflateStop, HEADER_CHECK, LARGEST_WINDOW_BITS,
    PRESET_DICTIONARY_FLAG, adler_after,
};
use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::fed_by_pieces::{Answered, FedByPieces, NotDecoded, Went};

const BYTES_HELD: u64 = 102_400;
const MADE_TOGETHER: usize = 4_096;
const BYTES_FOR_A_FIELD: usize = 4;
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const GZIP_HEADER_IS_CHECKED: u8 = 0x02;
const GZIP_EXTRA_FIELD: u8 = 0x04;
const GZIP_NAME: u8 = 0x08;
const GZIP_COMMENT: u8 = 0x10;
const GZIP_UNKNOWN_FLAGS: u8 = 0xe0;
const WINDOW_BITS_PER_WRAPPING: i32 = 16;
const SIZE_WITHIN_A_WRAPPING: u32 = 0x0f;
const SMALLEST_WINDOW_BITS: i32 = 8;
const MARKER: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InflateAnswer {
    GoesOn,
    Ended,
    WantsADictionary,
    IsDamaged,
    HasNothingToGoOnWith,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowAsked {
    bits: u8,
    takes: Taken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Taken {
    zlib: bool,
    gzip: bool,
}

impl WindowAsked {
    pub fn read(asked: i32) -> Option<Self> {
        let size = asked.unsigned_abs() & SIZE_WITHIN_A_WRAPPING;
        let bits = u8::try_from(size).ok()?;
        let is_a_size = (SMALLEST_WINDOW_BITS..WINDOW_BITS_PER_WRAPPING).contains(&i32::from(bits));
        let wrapping = asked.div_euclid(WINDOW_BITS_PER_WRAPPING);
        let (zlib, gzip) = match wrapping {
            -1 if is_a_size => (false, false),
            0 => (true, false),
            1 => (false, true),
            2 => (true, true),
            _ => return None,
        };
        (is_a_size || (wrapping >= 0 && bits == 0)).then_some(Self {
            bits,
            takes: Taken { zlib, gzip },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wrapped {
    AsZlib,
    AsGzip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Header,
    GzipFlags,
    GzipTime,
    GzipSystem,
    GzipExtraLength,
    GzipExtra { left: u16 },
    GzipText { flag: u8 },
    GzipCheck,
    Dictionary,
    DictionaryWanted,
    Data,
    Sum,
    Length,
    Ended,
}

struct Field {
    bytes: [u8; BYTES_FOR_A_FIELD],
    held: usize,
}

struct Damage {
    looked_at_again: Vec<u8>,
}

impl Damage {
    fn after(bytes: &[u8]) -> Self {
        Self {
            looked_at_again: bytes.to_vec(),
        }
    }
}

struct Search {
    looked_at_again: Vec<u8>,
    matched: usize,
}

struct Checks {
    adler: (u32, u32),
    crc: Crc,
    are_off: bool,
}

pub struct InflateGoingOn {
    data: DeflateDecoder,
    window_bits: u8,
    takes: Taken,
    has_no_wrapping: bool,
    found: Option<Wrapped>,
    stage: Stage,
    field: Field,
    gzip_flags: u8,
    header_crc: Crc,
    checks: Checks,
    search: Option<Search>,
    piece: Vec<u8>,
    piece_at: usize,
    call: Call,
    work: WorkMeter,
    _held: HistoryCharged,
}

#[derive(Default)]
struct Call {
    room: usize,
    used: usize,
    made: usize,
    run_began_with: (usize, usize),
}

enum Paused {
    ForInput,
    ToHandOver,
    ForRoom,
    Damaged(Damage),
    Ended,
    ForADictionary,
}

impl InflateGoingOn {
    pub const fn bytes_held_at_first() -> u64 {
        BYTES_HELD
    }

    pub fn new(
        window: WindowAsked,
        memory: &DecoderMemory,
        work: &WorkMeter,
    ) -> Result<Self, NotDecoded> {
        let held = memory
            .charged(BYTES_HELD)
            .map_err(|_| NotDecoded::OutOfMemory)?;
        let WindowAsked { bits, takes } = window;
        let has_no_wrapping = !takes.zlib && !takes.gzip;
        Ok(Self {
            data: DeflateDecoder::going_on_after_damage(work.clone()),
            window_bits: bits,
            takes,
            has_no_wrapping,
            found: None,
            stage: if has_no_wrapping {
                Stage::Data
            } else {
                Stage::Header
            },
            field: Field {
                bytes: [0; BYTES_FOR_A_FIELD],
                held: 0,
            },
            gzip_flags: 0,
            header_crc: Crc::new(),
            checks: Checks {
                adler: (1, 0),
                crc: Crc::new(),
                are_off: false,
            },
            search: None,
            piece: Vec::new(),
            piece_at: 0,
            call: Call::default(),
            work: work.clone(),
            _held: held,
        })
    }

    fn begin_a_run(&mut self) {
        self.call.run_began_with = (self.call.used, self.call.made);
        self.data.begin_a_run(self.window_bits);
    }

    fn answered(&self, answer: InflateAnswer) -> Went<InflateAnswer> {
        Went::Answers(Answered {
            answer,
            used: u32::try_from(self.call.used).unwrap_or(u32::MAX),
            made: u32::try_from(self.call.made).unwrap_or(u32::MAX),
        })
    }

    fn unread(&self) -> &[u8] {
        self.piece.get(self.piece_at..).unwrap_or_default()
    }

    fn takes(&mut self, bytes: usize) {
        self.piece_at = self.piece_at.saturating_add(bytes);
        self.call.used = self.call.used.saturating_add(bytes);
    }

    fn up_to_a_pause(&mut self, output: &mut Vec<u8>) -> Result<Paused, InputError> {
        loop {
            match self.stage {
                Stage::Ended => return Ok(Paused::Ended),
                Stage::DictionaryWanted => return Ok(Paused::ForADictionary),
                Stage::Data => {
                    if let Some(paused) = self.data_decoded(output)? {
                        return Ok(paused);
                    }
                }
                _ => {
                    if !self.field_gathered() {
                        return Ok(Paused::ForInput);
                    }
                    self.work.charge_within_the_budget(1)?;
                    match self.field_read() {
                        Ok(stage) => self.stage = stage,
                        Err(damage) => return Ok(Paused::Damaged(damage)),
                    }
                    self.field.held = 0;
                }
            }
        }
    }

    fn data_decoded(&mut self, output: &mut Vec<u8>) -> Result<Option<Paused>, InputError> {
        let left = self.call.room.saturating_sub(self.call.made);
        let room = left.min(MADE_TOGETHER.saturating_sub(output.len()));
        let held_before = output.len();
        let unread = self.piece.get(self.piece_at..).unwrap_or_default();
        let decoded = self.data.decode(unread, output, room);
        self.takes(decoded.used);
        let fresh = output.get(held_before..).unwrap_or_default();
        self.call.made = self.call.made.saturating_add(fresh.len());
        self.checks.take_in(self.found, fresh);
        Ok(Some(match decoded.stop {
            DeflateStop::OutputFull if self.call.made >= self.call.room => Paused::ForRoom,
            DeflateStop::OutputFull => Paused::ToHandOver,
            DeflateStop::InputShort => Paused::ForInput,
            DeflateStop::StreamEnd => {
                self.stage = if self.has_no_wrapping {
                    Stage::Ended
                } else {
                    Stage::Sum
                };
                return Ok(None);
            }
            DeflateStop::WorkSpent => return Err(InputError::WorkSpent),
            DeflateStop::Corrupt | DeflateStop::NeedsADictionary => {
                Paused::Damaged(Damage::after(self.data.looked_at_again()))
            }
        }))
    }

    const fn field_length(&self) -> usize {
        match self.stage {
            Stage::GzipExtra { .. } | Stage::GzipText { .. } => 1,
            Stage::Header
            | Stage::GzipFlags
            | Stage::GzipSystem
            | Stage::GzipExtraLength
            | Stage::GzipCheck => 2,
            Stage::GzipTime | Stage::Dictionary | Stage::Sum | Stage::Length => 4,
            Stage::DictionaryWanted | Stage::Data | Stage::Ended => 0,
        }
    }

    fn field_gathered(&mut self) -> bool {
        let wanted = self.field_length();
        let lacked = wanted.saturating_sub(self.field.held);
        let given = self.piece.iter().skip(self.piece_at).take(lacked);
        let slots = self.field.bytes.iter_mut().skip(self.field.held);
        let taken = slots.zip(given).map(|(slot, byte)| *slot = *byte).count();
        self.field.held = self.field.held.saturating_add(taken);
        self.takes(taken);
        self.field.held >= wanted
    }

    fn field_read(&mut self) -> Result<Stage, Damage> {
        let [first, second, third, fourth] = self.field.bytes;
        let two = [first, second];
        let four = self.field.bytes;
        let is_in_the_header_check = matches!(
            self.stage,
            Stage::GzipTime
                | Stage::GzipSystem
                | Stage::GzipExtraLength
                | Stage::GzipExtra { .. }
                | Stage::GzipText { .. }
        ) && self.gzip_flags & GZIP_HEADER_IS_CHECKED != 0;
        if is_in_the_header_check {
            let length = self.field_length();
            self.header_crc
                .update(four.get(..length).unwrap_or_default());
        }
        Ok(match self.stage {
            Stage::Header => self.header_read(two)?,
            Stage::GzipFlags => self.gzip_flags_read(two)?,
            Stage::GzipTime => Stage::GzipSystem,
            Stage::GzipSystem if self.gzip_flags & GZIP_EXTRA_FIELD != 0 => Stage::GzipExtraLength,
            Stage::GzipSystem => self.text_behind(GZIP_NAME),
            Stage::GzipExtraLength => self.extra_left(u16::from_le_bytes(two)),
            Stage::GzipExtra { left } => self.extra_left(left.saturating_sub(1)),
            Stage::GzipText { flag } if first != 0 => Stage::GzipText { flag },
            Stage::GzipText { flag: GZIP_NAME } => self.text_behind(GZIP_COMMENT),
            Stage::GzipText { .. } => self.header_ended(),
            Stage::GzipCheck => {
                let [low, high, ..] = self.header_crc.sum().to_le_bytes();
                if two != [low, high] {
                    return Err(Damage::after(&two));
                }
                self.data_follows()
            }
            Stage::Dictionary => Stage::DictionaryWanted,
            Stage::Sum => {
                let stands = match self.found {
                    Some(Wrapped::AsGzip) => self.checks.crc.sum().to_le_bytes(),
                    Some(Wrapped::AsZlib) | None => {
                        let (low, high) = self.checks.adler;
                        ((high << 16) | low).to_be_bytes()
                    }
                };
                self.checks.passed(four, stands)?;
                match self.found {
                    Some(Wrapped::AsGzip) => Stage::Length,
                    Some(Wrapped::AsZlib) | None => Stage::Ended,
                }
            }
            Stage::Length => {
                let made = self.checks.crc.amount().to_le_bytes();
                self.checks.passed([first, second, third, fourth], made)?;
                Stage::Ended
            }
            Stage::DictionaryWanted | Stage::Data | Stage::Ended => self.stage,
        })
    }

    fn header_read(&mut self, two: [u8; 2]) -> Result<Stage, Damage> {
        let [first, second] = two;
        if self.takes.gzip && two == GZIP_MAGIC {
            if self.window_bits == 0 {
                self.window_bits = LARGEST_WINDOW_BITS;
            }
            self.header_crc = Crc::new();
            self.header_crc.update(&two);
            return Ok(Stage::GzipFlags);
        }
        if !self.takes.zlib
            || !u16::from_be_bytes(two).is_multiple_of(HEADER_CHECK)
            || first & 0x0f != DEFLATE_METHOD
        {
            return Err(Damage::after(&two));
        }
        let window_bits = (first >> 4).saturating_add(8);
        if self.window_bits == 0 {
            self.window_bits = window_bits;
        }
        if window_bits > LARGEST_WINDOW_BITS || window_bits > self.window_bits {
            return Err(Damage::after(&[second]));
        }
        self.found = Some(Wrapped::AsZlib);
        Ok(if second & PRESET_DICTIONARY_FLAG == 0 {
            self.data_follows()
        } else {
            Stage::Dictionary
        })
    }

    fn gzip_flags_read(&mut self, two: [u8; 2]) -> Result<Stage, Damage> {
        let [method, flags] = two;
        self.gzip_flags = flags;
        self.found = Some(if two == [0, 0] {
            Wrapped::AsZlib
        } else {
            Wrapped::AsGzip
        });
        if method != DEFLATE_METHOD || flags & GZIP_UNKNOWN_FLAGS != 0 {
            return Err(Damage::after(&two));
        }
        if flags & GZIP_HEADER_IS_CHECKED != 0 {
            self.header_crc.update(&two);
        }
        Ok(Stage::GzipTime)
    }

    fn extra_left(&mut self, left: u16) -> Stage {
        if left == 0 {
            self.text_behind(GZIP_NAME)
        } else {
            Stage::GzipExtra { left }
        }
    }

    fn text_behind(&mut self, flag: u8) -> Stage {
        if self.gzip_flags & flag != 0 {
            Stage::GzipText { flag }
        } else if flag == GZIP_NAME {
            self.text_behind(GZIP_COMMENT)
        } else {
            self.header_ended()
        }
    }

    fn header_ended(&mut self) -> Stage {
        if self.gzip_flags & GZIP_HEADER_IS_CHECKED != 0 {
            Stage::GzipCheck
        } else {
            self.data_follows()
        }
    }

    fn data_follows(&mut self) -> Stage {
        self.data.begin_a_run(self.window_bits);
        Stage::Data
    }

    fn looked_for_the_marker(&mut self, mut search: Search) -> Result<Option<Search>, InputError> {
        for byte in std::mem::take(&mut search.looked_at_again) {
            search.look_at(byte);
            if search.is_over() {
                break;
            }
        }
        let mut looked = 0usize;
        for byte in self.unread() {
            if search.is_over() {
                break;
            }
            search.look_at(*byte);
            looked = looked.saturating_add(1);
        }
        self.takes(looked);
        self.work.charge_bytes_within_the_budget(
            ByteWork::Searched,
            u64::try_from(looked).unwrap_or(u64::MAX),
        )?;
        if !search.is_over() {
            return Ok(Some(search));
        }
        self.work
            .charge_setup_within_the_budget(SetupWork::DeflateBlock)?;
        self.has_no_wrapping |= self.found.is_none();
        self.checks.are_off = true;
        self.stage = Stage::Data;
        self.field.held = 0;
        self.data.start_the_next_raw_stream();
        self.begin_a_run();
        Ok(None)
    }
}

impl Search {
    fn behind(damage: Damage) -> Self {
        Self {
            looked_at_again: damage.looked_at_again,
            matched: 0,
        }
    }

    fn look_at(&mut self, byte: u8) {
        self.matched = if MARKER.get(self.matched) == Some(&byte) {
            self.matched.saturating_add(1)
        } else if byte == 0 {
            MARKER.len().saturating_sub(self.matched)
        } else {
            0
        };
    }

    const fn is_over(&self) -> bool {
        self.matched >= MARKER.len()
    }
}

impl Checks {
    fn take_in(&mut self, found: Option<Wrapped>, fresh: &[u8]) {
        if self.are_off {
            return;
        }
        match found {
            Some(Wrapped::AsZlib) => self.adler = adler_after(self.adler, fresh),
            Some(Wrapped::AsGzip) => self.crc.update(fresh),
            None => {}
        }
    }

    fn passed(&self, stored: [u8; 4], stands: [u8; 4]) -> Result<(), Damage> {
        if self.are_off || stored == stands {
            Ok(())
        } else {
            Err(Damage::after(&stored))
        }
    }
}

impl FedByPieces for InflateGoingOn {
    type Answer = InflateAnswer;

    fn begin_a_call(&mut self, room: u32, work: &WorkMeter) {
        self.work = work.clone();
        self.data.charge_from_now_on(work);
        self.piece.clear();
        self.piece_at = 0;
        self.call = Call {
            room: usize::try_from(room).unwrap_or(usize::MAX),
            ..Call::default()
        };
        self.begin_a_run();
    }

    fn take_in(&mut self, piece: &[u8]) {
        self.piece.clear();
        self.piece.extend_from_slice(piece);
        self.piece_at = 0;
    }

    fn bytes_to_grow_by(&self) -> u64 {
        0
    }

    fn grow(&mut self) -> Result<(), NotDecoded> {
        Ok(())
    }

    fn go_on(
        &mut self,
        follows: u32,
        output: &mut Vec<u8>,
    ) -> Result<Went<InflateAnswer>, NotDecoded> {
        loop {
            if let Some(search) = self.search.take() {
                let is_given_nothing =
                    search.looked_at_again.is_empty() && self.unread().is_empty();
                self.search = self.looked_for_the_marker(search)?;
                if self.search.is_some() {
                    return Ok(if follows > 0 {
                        Went::WantsInput
                    } else if is_given_nothing {
                        self.answered(InflateAnswer::HasNothingToGoOnWith)
                    } else {
                        self.answered(InflateAnswer::IsDamaged)
                    });
                }
            }
            let answer = match self.up_to_a_pause(output)? {
                Paused::Damaged(damage) => {
                    self.search = Some(Search::behind(damage));
                    continue;
                }
                Paused::ToHandOver => return Ok(Went::HandsOver),
                Paused::ForInput if follows > 0 => return Ok(Went::WantsInput),
                Paused::Ended => InflateAnswer::Ended,
                Paused::ForADictionary => InflateAnswer::WantsADictionary,
                Paused::ForInput | Paused::ForRoom
                    if self.call.run_began_with == (self.call.used, self.call.made) =>
                {
                    InflateAnswer::HasNothingToGoOnWith
                }
                Paused::ForInput | Paused::ForRoom => InflateAnswer::GoesOn,
            };
            return Ok(self.answered(answer));
        }
    }
}
