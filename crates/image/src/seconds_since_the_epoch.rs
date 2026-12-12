const SECONDS_IN_A_MINUTE: i64 = 60;
const SECONDS_IN_AN_HOUR: i64 = 3600;
const SECONDS_IN_A_DAY: i64 = 86_400;
const DAYS_IN_AN_ERA: i64 = 146_097;
const DAYS_FROM_THE_ERA_TO_THE_EPOCH: i64 = 719_468;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecondsSinceTheEpoch(pub i64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CivilTime {
    pub year: i64,
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
}

impl SecondsSinceTheEpoch {
    #[must_use]
    pub fn of_civil_time(time: CivilTime) -> Self {
        let days = i128::from(days_since_the_epoch(time.year, time.month))
            .saturating_add(i128::from(time.day).saturating_sub(1));
        let seconds = days
            .saturating_mul(i128::from(SECONDS_IN_A_DAY))
            .saturating_add(i128::from(time.hour).saturating_mul(i128::from(SECONDS_IN_AN_HOUR)))
            .saturating_add(i128::from(time.minute).saturating_mul(i128::from(SECONDS_IN_A_MINUTE)))
            .saturating_add(i128::from(time.second));
        Self(i64::try_from(seconds).unwrap_or(if seconds < 0 { i64::MIN } else { i64::MAX }))
    }

    #[must_use]
    pub fn civil_time(self) -> CivilTime {
        let days = self.0.div_euclid(SECONDS_IN_A_DAY);
        let of_the_day = self.0.rem_euclid(SECONDS_IN_A_DAY);
        let from_the_era = days.saturating_add(DAYS_FROM_THE_ERA_TO_THE_EPOCH);
        let era = from_the_era.div_euclid(DAYS_IN_AN_ERA);
        let day_of_era = from_the_era.rem_euclid(DAYS_IN_AN_ERA);
        let year_of_era = day_of_era
            .saturating_sub(day_of_era.div_euclid(1460))
            .saturating_add(day_of_era.div_euclid(36_524))
            .saturating_sub(day_of_era.div_euclid(146_096))
            .div_euclid(365);
        let day_of_year = day_of_era.saturating_sub(
            year_of_era
                .saturating_mul(365)
                .saturating_add(year_of_era.div_euclid(4))
                .saturating_sub(year_of_era.div_euclid(100)),
        );
        let month_from_march = day_of_year
            .saturating_mul(5)
            .saturating_add(2)
            .div_euclid(153);
        let day = day_of_year
            .saturating_sub(
                month_from_march
                    .saturating_mul(153)
                    .saturating_add(2)
                    .div_euclid(5),
            )
            .saturating_add(1);
        let month = if month_from_march < 10 {
            month_from_march.saturating_add(3)
        } else {
            month_from_march.saturating_sub(9)
        };
        let year = year_of_era
            .saturating_add(era.saturating_mul(400))
            .saturating_add(i64::from(month <= 2));
        CivilTime {
            year,
            month,
            day,
            hour: of_the_day.div_euclid(SECONDS_IN_AN_HOUR),
            minute: of_the_day
                .rem_euclid(SECONDS_IN_AN_HOUR)
                .div_euclid(SECONDS_IN_A_MINUTE),
            second: of_the_day.rem_euclid(SECONDS_IN_A_MINUTE),
        }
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
    era.saturating_mul(DAYS_IN_AN_ERA)
        .saturating_add(day_of_era)
        .saturating_sub(DAYS_FROM_THE_ERA_TO_THE_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::{CivilTime, SecondsSinceTheEpoch};

    #[test]
    fn a_civil_time_and_its_seconds_since_the_epoch_convert_both_ways() {
        for (time, seconds) in [
            ((1970, 1, 1, 0, 0, 0), 0),
            ((2000, 2, 29, 12, 30, 15), 951_827_415),
            ((2026, 12, 6, 0, 0, 0), 1_796_515_200),
            ((1969, 12, 31, 23, 59, 59), -1),
            ((2100, 3, 1, 0, 0, 0), 4_107_542_400),
        ] {
            assert_round_trip(time, seconds);
        }
        for endpoint in [i64::MIN, i64::MAX] {
            let civil = SecondsSinceTheEpoch(endpoint).civil_time();
            assert_eq!(
                SecondsSinceTheEpoch::of_civil_time(civil),
                SecondsSinceTheEpoch(endpoint)
            );
        }
    }

    fn assert_round_trip(time: (i64, i64, i64, i64, i64, i64), seconds: i64) {
        let (year, month, day, hour, minute, second) = time;
        {
            let civil = CivilTime {
                year,
                month,
                day,
                hour,
                minute,
                second,
            };
            assert_eq!(
                SecondsSinceTheEpoch::of_civil_time(civil),
                SecondsSinceTheEpoch(seconds)
            );
            assert_eq!(SecondsSinceTheEpoch(seconds).civil_time(), civil);
        }
    }
}
