use crate::authenticode::encoded_elements::{Cursor, Encoded, Reading, Unread};

const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const UTC_TIME_LENGTH: u64 = 13;
const GENERALIZED_TIME_LENGTH: u64 = 15;
const UTC_CENTURY_TURN: i64 = 50;
const ZULU: u8 = b'Z';
const SECONDS_IN_A_MINUTE: i64 = 60;
const SECONDS_IN_AN_HOUR: i64 = 3600;
const SECONDS_IN_A_DAY: i64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SecondsSinceTheEpoch(pub i64);

pub fn validity_time(encoded: &Encoded<'_>, cursor: &mut Cursor) -> Reading<SecondsSinceTheEpoch> {
    let element = encoded.next(cursor)?;
    let length = match element.tag {
        UTC_TIME => UTC_TIME_LENGTH,
        GENERALIZED_TIME => GENERALIZED_TIME_LENGTH,
        _ => return Err(Unread::Structure),
    };
    let text = encoded.bytes(element.contents.at, length)?;
    let mut digits = Digits { text: &text, at: 0 };
    let year = if element.tag == GENERALIZED_TIME {
        let first_two = digits.pair_at(0)?;
        digits.at = 4;
        first_two.saturating_mul(100).saturating_add(first_two)
    } else {
        let short_year = digits.pair()?;
        let century = if short_year >= UTC_CENTURY_TURN {
            1900
        } else {
            2000
        };
        short_year.saturating_add(century)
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
    let days = days_since_the_epoch(year, month).saturating_add(day.saturating_sub(1));
    Ok(SecondsSinceTheEpoch(
        days.saturating_mul(SECONDS_IN_A_DAY)
            .saturating_add(hour.saturating_mul(SECONDS_IN_AN_HOUR))
            .saturating_add(minute.saturating_mul(SECONDS_IN_A_MINUTE))
            .saturating_add(second),
    ))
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

fn days_since_the_epoch(year: i64, month: i64) -> i64 {
    let year_from_march = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = year_from_march.div_euclid(400);
    let year_of_era = year_from_march.rem_euclid(400);
    let month_from_march = month.saturating_add(9).rem_euclid(12);
    let day_of_year = month_from_march
        .saturating_mul(153)
        .saturating_add(2)
        .div_euclid(5);
    let day_of_era = year_of_era
        .saturating_mul(365)
        .saturating_add(year_of_era.div_euclid(4))
        .saturating_sub(year_of_era.div_euclid(100))
        .saturating_add(day_of_year);
    era.saturating_mul(146_097)
        .saturating_add(day_of_era)
        .saturating_sub(719_468)
}
