use std::time::Duration;

pub const LONGEST_RETRY_AFTER: Duration = Duration::from_hours(24);

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const SECONDS_PER_DAY: u64 = 86_400;

pub(crate) fn retry_after(value: &str, now: Option<Duration>) -> Option<Duration> {
    let value = value.trim();
    let delay = if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        value
            .parse::<u64>()
            .map_or(LONGEST_RETRY_AFTER, Duration::from_secs)
    } else {
        let date = Duration::from_secs(http_date(value)?);
        date.saturating_sub(now?)
    };
    Some(delay.min(LONGEST_RETRY_AFTER))
}

fn http_date(value: &str) -> Option<u64> {
    let (_weekday, rest) = value.split_once(", ")?;
    let mut parts = rest.split(' ');
    let day: u64 = parts.next()?.parse().ok()?;
    let month = parts.next()?;
    let year: u64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    let month = MONTHS.iter().position(|name| *name == month)?;
    let mut clock = time.split(':').map(|part| part.parse::<u64>().ok());
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    if clock.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_since_the_epoch(year, u64::try_from(month).ok()?.checked_add(1)?, day)?;
    days.checked_mul(SECONDS_PER_DAY)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)
}

fn days_since_the_epoch(year: u64, month: u64, day: u64) -> Option<u64> {
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let shifted_year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = shifted_year / 400;
    let year_of_era = shifted_year.checked_sub(era.checked_mul(400)?)?;
    let month_from_march = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let day_of_year = month_from_march
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era / 4)?
        .checked_sub(year_of_era / 100)?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Duration = Duration::from_secs(784_111_000);

    #[test]
    fn retry_after_is_a_delay_in_seconds_or_an_http_date() {
        assert_eq!(
            retry_after("120", Some(NOW)),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:49:37 GMT", Some(NOW)),
            Some(Duration::from_secs(777))
        );
        assert_eq!(
            retry_after("Thu, 01 Jan 1970 00:00:00 GMT", Some(NOW)),
            Some(Duration::ZERO)
        );
        assert_eq!(
            retry_after(
                "Tue, 29 Feb 2028 12:00:00 GMT",
                Some(Duration::from_secs(1_835_438_000))
            ),
            Some(Duration::from_secs(400))
        );
    }

    #[test]
    fn a_retry_after_is_never_longer_than_a_day() {
        for value in [
            "86401",
            "99999999999999999999999",
            "Fri, 31 Dec 9999 23:59:59 GMT",
        ] {
            assert_eq!(
                retry_after(value, Some(NOW)),
                Some(LONGEST_RETRY_AFTER),
                "{value}"
            );
        }
    }

    #[test]
    fn a_retry_after_not_understood_gives_no_time() {
        for value in [
            "",
            "-5",
            "soon",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "1e9",
            "+5",
        ] {
            assert_eq!(retry_after(value, Some(NOW)), None, "{value}");
        }
        assert_eq!(retry_after("Sun, 06 Nov 1994 08:49:37 GMT", None), None);
    }
}
