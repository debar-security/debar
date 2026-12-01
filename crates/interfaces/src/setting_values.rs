use std::fmt;
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Amount {
    Bounded(u64),
    Unbounded,
}

impl Amount {
    #[must_use]
    pub const fn limit(self) -> Option<u64> {
        match self {
            Self::Bounded(amount) => Some(amount),
            Self::Unbounded => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unboundable {
    Yes,
    No,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Size {
        default: Amount,
        unboundable: Unboundable,
    },
    Count {
        unit: &'static str,
        default: Amount,
        unboundable: Unboundable,
        ceiling: Option<u64>,
    },
    Duration {
        default: Amount,
        unboundable: Unboundable,
    },
    Switch {
        default: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    Amount(Amount),
    Switch(bool),
}

pub const UNBOUNDED: &str = "unbounded";

const SIZE_UNITS: [(&str, u64); 5] = [
    ("TiB", 1 << 40),
    ("GiB", 1 << 30),
    ("MiB", 1 << 20),
    ("KiB", 1 << 10),
    ("B", 1),
];

const DURATION_UNITS: [(&str, u64); 3] = [("min", 60_000), ("s", 1_000), ("ms", 1)];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueNotTaken {
    pub expected: String,
}

impl Kind {
    #[must_use]
    pub const fn default_value(self) -> Value {
        match self {
            Self::Size { default, .. }
            | Self::Count { default, .. }
            | Self::Duration { default, .. } => Value::Amount(default),
            Self::Switch { default } => Value::Switch(default),
        }
    }

    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::Size { .. } => "size",
            Self::Count { .. } => "count",
            Self::Duration { .. } => "duration",
            Self::Switch { .. } => "switch",
        }
    }

    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::Size { .. } => "bytes, written with B, KiB, MiB, GiB or TiB",
            Self::Count { unit, .. } => unit,
            Self::Duration { .. } => "time, written with ms, s or min",
            Self::Switch { .. } => "none, true or false",
        }
    }

    pub fn parse(self, text: &str) -> Result<Value, ValueNotTaken> {
        let parsed = match self {
            Self::Size { unboundable, .. } => {
                amount_with_units(text, &SIZE_UNITS, unboundable, None).map(Value::Amount)
            }
            Self::Duration { unboundable, .. } => {
                amount_with_units(text, &DURATION_UNITS, unboundable, None).map(Value::Amount)
            }
            Self::Count {
                unboundable,
                ceiling,
                ..
            } => amount_with_units(text, &[("", 1)], unboundable, ceiling).map(Value::Amount),
            Self::Switch { .. } => match text {
                "true" => Some(Value::Switch(true)),
                "false" => Some(Value::Switch(false)),
                _ => None,
            },
        };
        parsed.ok_or_else(|| ValueNotTaken {
            expected: self.expected(),
        })
    }

    fn expected(self) -> String {
        let (what, unboundable, ceiling) = match self {
            Self::Size { unboundable, .. } => (
                "a whole number followed by B, KiB, MiB, GiB or TiB",
                unboundable,
                None,
            ),
            Self::Duration { unboundable, .. } => {
                ("a whole number followed by ms, s or min", unboundable, None)
            }
            Self::Count {
                unboundable,
                ceiling,
                ..
            } => ("a whole number", unboundable, ceiling),
            Self::Switch { .. } => return "true or false".to_owned(),
        };
        let mut expected = what.to_owned();
        if let Some(ceiling) = ceiling {
            let _ = write!(expected, " of at most {ceiling}");
        }
        if unboundable == Unboundable::Yes {
            let _ = write!(expected, ", or {UNBOUNDED}");
        }
        expected
    }

    #[must_use]
    pub fn written(self, value: Value) -> WrittenValue {
        match (self, value) {
            (_, Value::Amount(Amount::Unbounded)) => WrittenValue::Text(UNBOUNDED.to_owned()),
            (Self::Size { .. }, Value::Amount(Amount::Bounded(bytes))) => {
                WrittenValue::Text(with_largest_whole_unit(bytes, &SIZE_UNITS))
            }
            (Self::Duration { .. }, Value::Amount(Amount::Bounded(milliseconds))) => {
                WrittenValue::Text(with_largest_whole_unit(milliseconds, &DURATION_UNITS))
            }
            (_, Value::Amount(Amount::Bounded(count))) => WrittenValue::Number(count),
            (_, Value::Switch(on)) => WrittenValue::Switch(on),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrittenValue {
    Text(String),
    Number(u64),
    Switch(bool),
}

impl fmt::Display for WrittenValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => write!(formatter, "\"{text}\""),
            Self::Number(number) if i64::try_from(*number).is_ok() => write!(formatter, "{number}"),
            Self::Number(number) => write!(formatter, "\"{number}\""),
            Self::Switch(on) => write!(formatter, "{on}"),
        }
    }
}

fn amount_with_units(
    text: &str,
    units: &[(&str, u64)],
    unboundable: Unboundable,
    ceiling: Option<u64>,
) -> Option<Amount> {
    if text == UNBOUNDED {
        return (unboundable == Unboundable::Yes).then_some(Amount::Unbounded);
    }
    let digits_end = text
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at_checked(digits_end)?;
    if digits.is_empty() {
        return None;
    }
    let (_, scale) = units.iter().find(|(name, _)| *name == unit)?;
    let amount = digits.parse::<u64>().ok()?.checked_mul(*scale)?;
    if ceiling.is_some_and(|ceiling| amount > ceiling) {
        return None;
    }
    Some(Amount::Bounded(amount))
}

fn with_largest_whole_unit(amount: u64, units: &[(&str, u64)]) -> String {
    units
        .iter()
        .find(|(_, scale)| amount.checked_rem(*scale) == Some(0) && (amount != 0 || *scale == 1))
        .and_then(|(name, scale)| Some(format!("{}{name}", amount.checked_div(*scale)?)))
        .unwrap_or_else(|| amount.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: Kind = Kind::Size {
        default: Amount::Bounded(0),
        unboundable: Unboundable::Yes,
    };
    const DEPTH: Kind = Kind::Count {
        unit: "levels",
        default: Amount::Bounded(16),
        unboundable: Unboundable::No,
        ceiling: Some(99),
    };
    const DURATION: Kind = Kind::Duration {
        default: Amount::Bounded(0),
        unboundable: Unboundable::No,
    };

    #[test]
    fn a_size_is_read_in_its_unit() {
        assert_eq!(
            SIZE.parse("10MiB"),
            Ok(Value::Amount(Amount::Bounded(10 << 20)))
        );
        assert_eq!(SIZE.parse("0B"), Ok(Value::Amount(Amount::Bounded(0))));
        assert_eq!(
            SIZE.parse("unbounded"),
            Ok(Value::Amount(Amount::Unbounded))
        );
    }

    #[test]
    fn a_size_without_its_unit_or_too_large_is_refused() {
        for text in [
            "10",
            "MiB",
            "10 MiB",
            "10mib",
            "-1B",
            "",
            "18446744073709551615KiB",
        ] {
            assert!(SIZE.parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_count_above_its_ceiling_or_unbounded_when_it_may_not_be_is_refused() {
        assert_eq!(DEPTH.parse("99"), Ok(Value::Amount(Amount::Bounded(99))));
        assert!(DEPTH.parse("100").is_err());
        assert!(DEPTH.parse("unbounded").is_err());
        assert!(DEPTH.parse("1B").is_err());
    }

    #[test]
    fn a_duration_is_read_in_its_unit() {
        assert_eq!(
            DURATION.parse("2min"),
            Ok(Value::Amount(Amount::Bounded(120_000)))
        );
        assert_eq!(
            DURATION.parse("1500ms"),
            Ok(Value::Amount(Amount::Bounded(1_500)))
        );
        assert!(DURATION.parse("120").is_err());
    }

    #[test]
    fn a_value_is_written_in_its_largest_whole_unit_and_reads_back() {
        for (kind, text, written) in [
            (SIZE, "1024KiB", "\"1MiB\""),
            (SIZE, "1025B", "\"1025B\""),
            (SIZE, "0B", "\"0B\""),
            (SIZE, "unbounded", "\"unbounded\""),
            (DURATION, "120000ms", "\"2min\""),
            (DURATION, "1500ms", "\"1500ms\""),
            (DEPTH, "16", "16"),
        ] {
            let value = kind.parse(text).unwrap();
            let shown = kind.written(value).to_string();
            assert_eq!(shown, written);
            assert_eq!(kind.parse(shown.trim_matches('"')), Ok(value));
        }
    }
}
