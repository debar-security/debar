use std::fmt;

use crate::effective_settings::EffectiveSettings;
use crate::setting_values::{Amount, Kind, Value};
use crate::settings_table::{Setting, SettingId, settings_table};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Taken {
    SizeOrUnbounded,
    Size { default: u64, largest: u64 },
    Count { unit: &'static str, default: u64 },
    Duration { default: u64 },
}

impl Taken {
    pub(crate) const fn kind(self) -> Kind {
        match self {
            Self::SizeOrUnbounded => Kind::Size {
                default: Amount::Unbounded,
            },
            Self::Size { default, largest } => Kind::BoundedSize { default, largest },
            Self::Count { unit, default } => Kind::BoundedCount { unit, default },
            Self::Duration { default } => Kind::BoundedDuration { default },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    pub setting: String,
    pub taken_from_it: TakenFromIt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakenFromIt {
    ItsValue,
    TheDefaultSinceItIsUnbounded,
    TheDefaultSinceItIsSmaller,
}

impl fmt::Display for Followed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let setting = &self.setting;
        match self.taken_from_it {
            TakenFromIt::ItsValue => write!(formatter, "auto: {setting}"),
            TakenFromIt::TheDefaultSinceItIsUnbounded => {
                write!(formatter, "auto: this much, since {setting} is unbounded")
            }
            TakenFromIt::TheDefaultSinceItIsSmaller => {
                write!(formatter, "auto: this much, since {setting} is smaller")
            }
        }
    }
}

fn taken_from(followed: Amount, taken: Taken) -> (Value, TakenFromIt) {
    match (taken, followed) {
        (Taken::SizeOrUnbounded, amount) => (Value::Amount(amount), TakenFromIt::ItsValue),
        (Taken::Size { default, largest }, Amount::Bounded(size)) if size > default => (
            Value::Amount(Amount::Bounded(size.min(largest))),
            TakenFromIt::ItsValue,
        ),
        (Taken::Size { default, .. }, Amount::Bounded(_)) => (
            Value::Amount(Amount::Bounded(default)),
            TakenFromIt::TheDefaultSinceItIsSmaller,
        ),
        (Taken::Count { .. }, Amount::Bounded(count)) => {
            (Value::Count(count), TakenFromIt::ItsValue)
        }
        (Taken::Duration { .. }, amount @ Amount::Bounded(_)) => {
            (Value::Amount(amount), TakenFromIt::ItsValue)
        }
        (Taken::Count { default, .. }, Amount::Unbounded) => (
            Value::Count(default),
            TakenFromIt::TheDefaultSinceItIsUnbounded,
        ),
        (Taken::Size { default, .. } | Taken::Duration { default }, Amount::Unbounded) => (
            Value::Amount(Amount::Bounded(default)),
            TakenFromIt::TheDefaultSinceItIsUnbounded,
        ),
    }
}

impl EffectiveSettings {
    pub(crate) fn settle_what_follows_another(&mut self) {
        for (id, followed, taken) in settings_that_follow_another() {
            let Some(amount) = self.amount_of(followed) else {
                continue;
            };
            let (value, taken_from_it) = taken_from(amount, taken);
            let setting = settings_table()
                .iter()
                .find(|setting| setting.id == followed)
                .map_or_else(String::new, Setting::name);
            self.follow(
                id,
                value,
                Followed {
                    setting,
                    taken_from_it,
                },
            );
        }
    }
}

fn settings_that_follow_another() -> impl Iterator<Item = (SettingId, SettingId, Taken)> {
    settings_table()
        .into_iter()
        .filter_map(|setting| match setting.kind {
            Kind::Follows { followed, taken } => Some((setting.id, followed, taken)),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: Taken = Taken::Size {
        default: 10,
        largest: 40,
    };
    const COUNT: Taken = Taken::Count {
        unit: "objects",
        default: 10,
    };

    #[test]
    fn what_is_taken_is_the_followed_amount_or_the_default_where_that_cannot_be() {
        let bounded = |amount| Value::Amount(Amount::Bounded(amount));
        for (taken, followed, expected) in [
            (SIZE, Amount::Bounded(20), bounded(20)),
            (SIZE, Amount::Bounded(5), bounded(10)),
            (SIZE, Amount::Bounded(50), bounded(40)),
            (SIZE, Amount::Unbounded, bounded(10)),
            (COUNT, Amount::Bounded(3), Value::Count(3)),
            (COUNT, Amount::Unbounded, Value::Count(10)),
            (
                Taken::Duration { default: 10 },
                Amount::Bounded(3),
                bounded(3),
            ),
            (
                Taken::SizeOrUnbounded,
                Amount::Unbounded,
                Value::Amount(Amount::Unbounded),
            ),
        ] {
            assert_eq!(taken_from(followed, taken).0, expected);
        }
    }
}
