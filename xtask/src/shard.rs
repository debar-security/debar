use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shard {
    number: usize,
    of: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ShardRefused(String);

impl fmt::Display for ShardRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a shard is written NUMBER/COUNT with 1 <= NUMBER <= COUNT, not `{}`",
            self.0
        )
    }
}

impl Shard {
    pub fn parse(text: &str) -> Result<Self, ShardRefused> {
        let refused = || ShardRefused(text.to_owned());
        let (number, of) = text.split_once('/').ok_or_else(refused)?;
        let number: usize = number.parse().map_err(|_| refused())?;
        let of: usize = of.parse().map_err(|_| refused())?;
        if number == 0 || number > of {
            return Err(refused());
        }
        Ok(Self { number, of })
    }

    #[must_use]
    pub fn takes_position(self, position: usize) -> bool {
        position
            .checked_rem(self.of)
            .and_then(|remainder| remainder.checked_add(1))
            == Some(self.number)
    }

    #[must_use]
    pub fn nextest_partition(self) -> String {
        format!("count:{}/{}", self.number, self.of)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_position_belongs_to_exactly_one_shard_of_a_count() {
        let shards: Vec<Shard> = (1..=3)
            .map(|number| Shard::parse(&format!("{number}/3")).unwrap())
            .collect();
        for position in 0..10 {
            let owners = shards
                .iter()
                .filter(|shard| shard.takes_position(position))
                .count();
            assert_eq!(owners, 1);
        }
    }

    #[test]
    fn a_shard_is_handed_to_nextest_as_a_round_robin_partition() {
        assert_eq!(
            Shard::parse("2/5").unwrap().nextest_partition(),
            "count:2/5"
        );
    }

    #[test]
    fn a_shard_outside_its_count_or_not_written_as_two_numbers_is_refused() {
        for text in ["0/3", "4/3", "1", "a/3", "1/b", "/3", "1/0", ""] {
            assert!(Shard::parse(text).is_err(), "{text}");
        }
    }
}
