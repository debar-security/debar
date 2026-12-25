const CHARACTERS_IN_A_GROUP: u8 = 4;
const REFERENCE_BLOCK: usize = 1024;
const REFERENCE_GROUPS_HELD: usize = 64;
const BYTES_FROM_THE_GROUPS_HELD: u64 = 48;
const MOST_PADDING: usize = 2;
const PADDING: u8 = 64;
const SPACE: u8 = 65;
const END_OF_INPUT: u8 = 66;
const INVALID: u8 = 67;
const VALUES: [u8; 256] = values();

const fn values() -> [u8; 256] {
    let mut values = [0u8; 256];
    let mut rest: &mut [u8] = &mut values;
    let mut byte = 0u8;
    while let Some((value, others)) = rest.split_first_mut() {
        *value = value_of(byte);
        rest = others;
        byte = byte.wrapping_add(1);
    }
    values
}

const fn value_of(byte: u8) -> u8 {
    match byte {
        b'A'..=b'Z' => byte.wrapping_sub(b'A'),
        b'a'..=b'z' => byte.wrapping_sub(b'a').wrapping_add(26),
        b'0'..=b'9' => byte.wrapping_sub(b'0').wrapping_add(52),
        b'+' => 62,
        b'/' => 63,
        b'=' => PADDING,
        b' ' | b'\t' | b'\r' | b'\n' => SPACE,
        b'-' => END_OF_INPUT,
        _ => INVALID,
    }
}

fn value(byte: u8) -> u8 {
    VALUES.get(usize::from(byte)).copied().unwrap_or(INVALID)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WholeReading {
    pub length: u64,
    pub digits: u64,
    pub not_digits: u64,
    pub first_digit_at: u64,
    pub ends_as_it_should: bool,
}

impl WholeReading {
    pub const fn is_clean(&self) -> bool {
        self.not_digits == 0 && self.ends_as_it_should
    }
}

#[derive(Default)]
pub struct WholeDecoder {
    group: u32,
    held: u8,
    padding: u8,
    passed: u64,
    digits: u64,
    not_digits: u64,
    first_digit_at: Option<u64>,
    misplaced: bool,
    ended_once: bool,
    length: u64,
}

impl WholeDecoder {
    pub fn decode<E>(
        &mut self,
        text: &[u8],
        put: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        for (at, byte) in (0u64..).zip(text) {
            let value = value(*byte);
            if value < PADDING {
                if self.digits == 0 {
                    self.first_digit_at = Some(self.passed.saturating_add(at));
                }
                self.misplaced |= self.padding > 0 || self.ended_once;
                if self.padding > 0 {
                    self.end_a_group(put)?;
                }
                self.digits = self.digits.saturating_add(1);
                self.group = (self.group << 6) | u32::from(value);
                self.held = self.held.saturating_add(1);
                if self.held == CHARACTERS_IN_A_GROUP {
                    self.put_the_group(3, put)?;
                }
            } else if value == PADDING {
                self.padding = self.padding.saturating_add(1);
                if self.held.saturating_add(self.padding) == CHARACTERS_IN_A_GROUP {
                    self.ended_once = true;
                    self.end_a_group(put)?;
                }
            } else if value != SPACE {
                self.not_digits = self.not_digits.saturating_add(1);
            }
        }
        self.passed = self
            .passed
            .saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    pub fn finish<E>(
        mut self,
        put: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<WholeReading, E> {
        let ends_as_it_should = !self.misplaced && self.held == 0 && self.padding == 0;
        self.end_a_group(put)?;
        Ok(WholeReading {
            length: self.length,
            digits: self.digits,
            not_digits: self.not_digits,
            first_digit_at: self.first_digit_at.unwrap_or(self.passed),
            ends_as_it_should,
        })
    }

    fn end_a_group<E>(&mut self, put: &mut impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        self.misplaced |= self.held < 2 && self.padding > 0;
        let bytes = self.held.saturating_sub(1);
        while self.held > 0 && self.held < CHARACTERS_IN_A_GROUP {
            self.group <<= 6;
            self.held = self.held.saturating_add(1);
        }
        self.padding = 0;
        self.put_the_group(usize::from(bytes), put)
    }

    fn put_the_group<E>(
        &mut self,
        bytes: usize,
        put: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let [_, decoded @ ..] = self.group.to_be_bytes();
        let decoded = decoded.get(..bytes).unwrap_or_default();
        self.group = 0;
        self.held = 0;
        self.length = self
            .length
            .saturating_add(u64::try_from(decoded.len()).unwrap_or(0));
        if decoded.is_empty() {
            return Ok(());
        }
        put(decoded)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadingOfTheReference {
    pub starts_at: u64,
    pub length: u64,
}

enum Place {
    LookingForALine { past_a_long_one: bool },
    Decoding,
    Ended,
}

pub struct ReferenceSurvey {
    block: Vec<u8>,
    place: Place,
    groups: Groups,
    starts_at: u64,
    decoded: u64,
    passed: u64,
    padding_at_the_end: u64,
}

impl ReferenceSurvey {
    pub fn new() -> Self {
        Self {
            block: Vec::new(),
            place: Place::LookingForALine {
                past_a_long_one: false,
            },
            groups: Groups::default(),
            starts_at: 0,
            decoded: 0,
            passed: 0,
            padding_at_the_end: 0,
        }
    }

    pub fn read(&mut self, text: &[u8]) {
        let padding = text.iter().rev().take_while(|byte| **byte == b'=').count();
        let padding_here = u64::try_from(padding).unwrap_or(u64::MAX);
        self.padding_at_the_end = if padding == text.len() {
            self.padding_at_the_end.saturating_add(padding_here)
        } else {
            padding_here
        };
        let mut rest = text;
        while !rest.is_empty() {
            if matches!(self.place, Place::Ended) {
                self.passed = self.passed.saturating_add(length(rest));
                return;
            }
            let room = REFERENCE_BLOCK
                .saturating_sub(self.block.len())
                .min(rest.len());
            let (now, later) = rest.split_at(room);
            self.block.extend_from_slice(now);
            self.passed = self.passed.saturating_add(length(now));
            rest = later;
            if self.block.len() == REFERENCE_BLOCK {
                self.a_block_is_held();
            }
        }
    }

    pub fn finish(mut self) -> Option<ReadingOfTheReference> {
        if !self.block.is_empty() {
            self.a_block_is_held();
        }
        let padding = self.padding_at_the_end.min(self.passed.saturating_sub(1));
        let most = self
            .passed
            .saturating_mul(3)
            .checked_div(4)
            .unwrap_or(0)
            .saturating_sub(padding);
        let length = self.decoded.min(most);
        (length > 0).then_some(ReadingOfTheReference {
            starts_at: self.starts_at,
            length,
        })
    }

    fn a_block_is_held(&mut self) {
        let block = std::mem::take(&mut self.block);
        match self.place {
            Place::LookingForALine { past_a_long_one } => {
                self.look_for_a_line(&block, past_a_long_one);
            }
            Place::Decoding => {
                self.decode(&block);
                self.block = block;
                self.block.clear();
            }
            Place::Ended => {}
        }
    }

    fn look_for_a_line(&mut self, block: &[u8], past_a_long_one: bool) {
        let mut rest = block;
        let mut past_a_long_one = past_a_long_one;
        while let Some(line_feed) = memchr::memchr(b'\n', rest) {
            let (line, after) = rest.split_at(line_feed.saturating_add(1));
            if std::mem::take(&mut past_a_long_one) {
                rest = after;
                continue;
            }
            let read = Groups::default().read(line);
            if read.ended == GroupsEnd::GoOn || read.decoded > 0 {
                self.starts_at = self.passed.saturating_sub(length(rest));
                self.place = Place::Decoding;
                self.decode(rest);
                return;
            }
            rest = after;
        }
        if rest.len() == REFERENCE_BLOCK {
            past_a_long_one = true;
        } else {
            self.block.extend_from_slice(rest);
        }
        self.place = Place::LookingForALine { past_a_long_one };
    }

    fn decode(&mut self, block: &[u8]) {
        let read = self.groups.read(block);
        if read.ended != GroupsEnd::Failed {
            self.decoded = self.decoded.saturating_add(read.decoded);
        }
        if read.ended != GroupsEnd::GoOn {
            self.place = Place::Ended;
        }
    }
}

fn length(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupsEnd {
    GoOn,
    AtTheEndOfTheInput,
    Failed,
}

struct GroupsRead {
    decoded: u64,
    ended: GroupsEnd,
}

#[derive(Default)]
struct Groups {
    held: usize,
    padding_held: usize,
}

impl Groups {
    fn read(&mut self, text: &[u8]) -> GroupsRead {
        let mut padding = self.padding_held;
        let mut decoded = 0u64;
        let mut input_ends = false;
        let failed = |decoded| GroupsRead {
            decoded,
            ended: GroupsEnd::Failed,
        };
        for byte in text {
            let value = value(*byte);
            if value == SPACE {
                continue;
            }
            if value < PADDING {
                if padding > 0 {
                    return failed(decoded);
                }
            } else if value == PADDING {
                padding = padding.saturating_add(1);
                self.padding_held = self.padding_held.saturating_add(1);
                if padding > MOST_PADDING {
                    return failed(decoded);
                }
            } else if value == END_OF_INPUT {
                input_ends = true;
                break;
            } else {
                return failed(decoded);
            }
            self.held = self.held.saturating_add(1);
            if self.held == REFERENCE_GROUPS_HELD {
                decoded = decoded
                    .saturating_add(BYTES_FROM_THE_GROUPS_HELD)
                    .saturating_sub(length_of(padding));
                self.held = 0;
                self.padding_held = 0;
            }
        }
        if self.held > 0 {
            if self.held.is_multiple_of(usize::from(CHARACTERS_IN_A_GROUP)) {
                let whole = length_of(self.held)
                    .saturating_mul(3)
                    .checked_div(4)
                    .unwrap_or(0);
                decoded = decoded
                    .saturating_add(whole)
                    .saturating_sub(length_of(padding));
                self.held = 0;
                self.padding_held = 0;
            } else if input_ends {
                return failed(decoded);
            }
        }
        GroupsRead {
            decoded,
            ended: if input_ends || (self.held == 0 && padding > 0) {
                GroupsEnd::AtTheEndOfTheInput
            } else {
                GroupsEnd::GoOn
            },
        }
    }
}

fn length_of(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}
