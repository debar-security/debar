use debar_image::{CivilTime, SecondsSinceTheEpoch};

use crate::authenticode::certificates::ValidityReadings;
use crate::authenticode::encoded_elements::{Cursor, Encoded, Reading, Unread};

const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const UTC_TIME_LENGTH: u64 = 13;
const GENERALIZED_TIME_LENGTH: u64 = 15;
const UTC_CENTURY_TURN: i64 = 50;
const ZULU: u8 = b'Z';
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeWindow {
    TheReferencesFixedWidth,
    TheFieldsDeclaredLength,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidityTime {
    pub as_the_reference_reads_it: SecondsSinceTheEpoch,
    pub as_written: Option<SecondsSinceTheEpoch>,
}

pub fn validity_time(encoded: &Encoded<'_>, cursor: &mut Cursor) -> Reading<ValidityTime> {
    let read = time_read(encoded, cursor, TimeWindow::TheReferencesFixedWidth)?;
    Ok(ValidityTime {
        as_the_reference_reads_it: read.moment,
        as_written: read.moment_as_written.filter(|_| read.written_exactly()),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningTime {
    pub as_written: SecondsSinceTheEpoch,
    pub as_the_reference_reads_it: SecondsSinceTheEpoch,
}

impl SigningTime {
    pub fn falls_within(self, validity: ValidityReadings) -> bool {
        validity.holds_at(self.as_written) && validity.holds_at(self.as_the_reference_reads_it)
    }
}

pub fn signing_time(encoded: &Encoded<'_>, cursor: &mut Cursor) -> Reading<SigningTime> {
    let read = time_read(encoded, cursor, TimeWindow::TheFieldsDeclaredLength)?;
    match read.moment_as_written {
        Some(as_written) if read.written_exactly() => {
            Ok(SigningTime {
                as_written,
                as_the_reference_reads_it: read.moment,
            })
        }
        _ => Err(Unread::Structure),
    }
}

struct TimeRead {
    moment: SecondsSinceTheEpoch,
    moment_as_written: Option<SecondsSinceTheEpoch>,
    declared_length: u64,
    parsed_length: u64,
    every_reading_a_calendar_day: bool,
}

impl TimeRead {
    const fn written_exactly(&self) -> bool {
        self.declared_length == self.parsed_length && self.every_reading_a_calendar_day
    }
}

fn time_read(encoded: &Encoded<'_>, cursor: &mut Cursor, window: TimeWindow) -> Reading<TimeRead> {
    let element = encoded.next(cursor)?;
    let fixed_width = match element.tag {
        UTC_TIME => UTC_TIME_LENGTH,
        GENERALIZED_TIME => GENERALIZED_TIME_LENGTH,
        _ => return Err(Unread::Structure),
    };
    let length = match window {
        TimeWindow::TheReferencesFixedWidth => fixed_width,
        TimeWindow::TheFieldsDeclaredLength if element.contents.length <= fixed_width => {
            element.contents.length
        }
        TimeWindow::TheFieldsDeclaredLength => return Err(Unread::Structure),
    };
    let text = encoded.bytes(element.contents.at, length)?;
    let mut digits = Digits { text: &text, at: 0 };
    let (year, year_as_written) = if element.tag == GENERALIZED_TIME {
        let century = digits.pair_at(0)?;
        let year_of_the_century = digits.pair_at(2).ok();
        digits.at = 4;
        let in_century = |year_of_the_century: i64| {
            century
                .saturating_mul(100)
                .saturating_add(year_of_the_century)
        };
        (in_century(century), year_of_the_century.map(in_century))
    } else {
        let short_year = digits.pair()?;
        let century = if short_year >= UTC_CENTURY_TURN {
            1900
        } else {
            2000
        };
        let year = short_year.saturating_add(century);
        (year, Some(year))
    };
    let month = digits.pair_within(1, 12)?;
    let day = digits.pair_within(1, 31)?;
    let hour = digits.pair_within(0, 23)?;
    let minute = digits.pair_within(0, 59)?;
    let second = if digits.next_is(ZULU) {
        0
    } else {
        let second = digits.pair_within(0, 59)?;
        if !digits.next_is(ZULU) {
            return Err(Unread::Structure);
        }
        second
    };
    let civil_time_in = |year: i64| CivilTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    };
    let moment_in = |year: i64| SecondsSinceTheEpoch::of_civil_time(civil_time_in(year));
    let a_calendar_day_in = |year: i64| moment_in(year).civil_time() == civil_time_in(year);
    Ok(TimeRead {
        moment: moment_in(year),
        moment_as_written: year_as_written.map(moment_in),
        declared_length: element.contents.length,
        parsed_length: u64::try_from(digits.at.saturating_add(1)).unwrap_or(u64::MAX),
        every_reading_a_calendar_day: a_calendar_day_in(year)
            && year_as_written.is_none_or(a_calendar_day_in),
    })
}

struct Digits<'t> {
    text: &'t [u8],
    at: usize,
}

impl Digits<'_> {
    fn pair_at(&self, at: usize) -> Reading<i64> {
        let digit = |offset: usize| {
            self.text
                .get(at.saturating_add(offset))
                .filter(|byte| byte.is_ascii_digit())
                .map(|byte| i64::from(byte.saturating_sub(b'0')))
                .ok_or(Unread::Structure)
        };
        Ok(digit(0)?.saturating_mul(10).saturating_add(digit(1)?))
    }

    fn pair(&mut self) -> Reading<i64> {
        let value = self.pair_at(self.at)?;
        self.at = self.at.saturating_add(2);
        Ok(value)
    }

    fn pair_within(&mut self, lowest: i64, highest: i64) -> Reading<i64> {
        let value = self.pair()?;
        if (lowest..=highest).contains(&value) {
            Ok(value)
        } else {
            Err(Unread::Structure)
        }
    }

    fn next_is(&self, expected: u8) -> bool {
        self.text.get(self.at) == Some(&expected)
    }
}
