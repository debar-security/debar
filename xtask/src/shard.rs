use std::fmt;
use std::num::NonZeroUsize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shard {
    position: usize,
    of: NonZeroUsize,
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
        let number: NonZeroUsize = number.parse().map_err(|_| refused())?;
        let of: NonZeroUsize = of.parse().map_err(|_| refused())?;
        if number > of {
            return Err(refused());
        }
        Ok(Self {
            position: number.get().saturating_sub(1),
            of,
        })
    }

    #[must_use]
    pub fn takes<T>(self, items: Vec<(f64, T)>) -> Vec<(f64, T)> {
        let mut costliest_first = items;
        costliest_first.sort_by(|(one, _), (other, _)| other.total_cmp(one));
        let mut filled = vec![0.0_f64; self.of.get()];
        let mut own = Vec::new();
        for (cost, item) in costliest_first {
            let emptiest = filled
                .iter()
                .enumerate()
                .min_by(|(_, one), (_, other)| one.total_cmp(other))
                .map_or(0, |(position, _)| position);
            if let Some(filled) = filled.get_mut(emptiest) {
                *filled += cost;
            }
            if emptiest == self.position {
                own.push((cost, item));
            }
        }
        own
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shards(of: usize) -> impl Iterator<Item = Shard> {
        (1..=of).map(move |number| Shard::parse(&format!("{number}/{of}")).unwrap())
    }

    #[test]
    fn the_shards_together_take_every_item_once() {
        for of in 1..=9 {
            for count in [0_usize, 1, 5, 100] {
                let items: Vec<(f64, usize)> = (0..count)
                    .map(|item| (f64::from(u32::try_from(item % 7).unwrap()), item))
                    .collect();

                let mut taken: Vec<usize> = shards(of)
                    .flat_map(|shard| shard.takes(items.clone()))
                    .map(|(_, item)| item)
                    .collect();

                taken.sort_unstable();
                assert_eq!(taken, (0..count).collect::<Vec<_>>(), "{count} in {of}");
            }
        }
    }

    #[test]
    fn the_shards_cost_as_much_as_one_another_whatever_the_order_of_the_items() {
        let items = vec![(1.0, 'a'), (9.0, 'b'), (5.0, 'c'), (4.0, 'd'), (8.0, 'e')];

        let costs: Vec<f64> = shards(3)
            .map(|shard| {
                shard
                    .takes(items.clone())
                    .iter()
                    .map(|(cost, _)| cost)
                    .sum()
            })
            .collect();

        assert_eq!(costs, [9.0, 9.0, 9.0]);
    }

    #[test]
    fn a_shard_is_given_its_costliest_items_first() {
        let own = Shard::parse("1/1")
            .unwrap()
            .takes(vec![(1.0, 'a'), (3.0, 'b'), (2.0, 'c')]);

        assert_eq!(own, [(3.0, 'b'), (2.0, 'c'), (1.0, 'a')]);
    }

    #[test]
    fn a_shard_outside_its_count_or_not_written_as_two_numbers_is_refused() {
        for text in ["0/3", "4/3", "1", "a/3", "1/b", "/3", "1/0", "0/0", ""] {
            assert!(Shard::parse(text).is_err(), "{text}");
        }
    }
}
