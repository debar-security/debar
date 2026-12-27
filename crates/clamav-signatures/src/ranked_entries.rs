use std::cmp::Ordering;

#[derive(Debug, Default)]
pub struct RankedEntries {
    top: Option<Box<Entry>>,
}

#[derive(Debug)]
struct Entry {
    held: RankedEntry,
    lowest_rank: usize,
    highest_rank: usize,
    count: usize,
    height: u32,
    before: RankedEntries,
    after: RankedEntries,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RankedEntry {
    pub index: usize,
    pub rank: usize,
}

impl RankedEntries {
    pub fn in_order(entries: &[RankedEntry]) -> Self {
        let (before, rest) = entries.split_at(entries.len() / 2);
        rest.split_first()
            .map_or_else(Self::default, |(middle, after)| {
                Self::balanced(Self::in_order(before), *middle, Self::in_order(after))
            })
    }

    pub fn count(&self) -> usize {
        self.top.as_ref().map_or(0, |top| top.count)
    }

    pub fn followed_by(self, after: Self) -> Self {
        match self.without_last() {
            None => after,
            Some((before, last)) => Self::joined(before, last, after),
        }
    }

    pub fn led_by(self, first: RankedEntry) -> Self {
        Self::joined(Self::default(), first, self)
    }

    pub fn without_first(self) -> Option<(RankedEntry, Self)> {
        let top = *self.top?;
        Some(match top.before.without_first() {
            None => (top.held, top.after),
            Some((first, before)) => (first, Self::joined(before, top.held, top.after)),
        })
    }

    pub fn without_last(self) -> Option<(Self, RankedEntry)> {
        let top = *self.top?;
        Some(match top.after.without_last() {
            None => (top.before, top.held),
            Some((after, last)) => (Self::joined(top.before, top.held, after), last),
        })
    }

    pub fn split_before_the_first_above(self, rank: usize) -> (Self, Self) {
        let Some(top) = self.top else {
            return (Self::default(), Self::default());
        };
        if top.highest_rank <= rank {
            return (Self { top: Some(top) }, Self::default());
        }
        let top = *top;
        if top
            .before
            .highest_rank()
            .is_some_and(|highest| highest > rank)
        {
            let (within, rest) = top.before.split_before_the_first_above(rank);
            (within, Self::joined(rest, top.held, top.after))
        } else if top.held.rank > rank {
            (top.before, top.after.led_by(top.held))
        } else {
            let (within, rest) = top.after.split_before_the_first_above(rank);
            (Self::joined(top.before, top.held, within), rest)
        }
    }

    pub fn split_behind_the_last_within(self, rank: usize) -> (Self, Self) {
        let Some(top) = self.top else {
            return (Self::default(), Self::default());
        };
        if top.lowest_rank > rank {
            return (Self::default(), Self { top: Some(top) });
        }
        let top = *top;
        if top.after.lowest_rank().is_some_and(|lowest| lowest <= rank) {
            let (rest, above) = top.after.split_behind_the_last_within(rank);
            (Self::joined(top.before, top.held, rest), above)
        } else if top.held.rank <= rank {
            (
                Self::joined(top.before, top.held, Self::default()),
                top.after,
            )
        } else {
            let (rest, above) = top.before.split_behind_the_last_within(rank);
            (rest, Self::joined(above, top.held, top.after))
        }
    }

    fn lowest_rank(&self) -> Option<usize> {
        self.top.as_ref().map(|top| top.lowest_rank)
    }

    fn highest_rank(&self) -> Option<usize> {
        self.top.as_ref().map(|top| top.highest_rank)
    }

    fn height(&self) -> u32 {
        self.top.as_ref().map_or(0, |top| top.height)
    }

    fn joined(before: Self, held: RankedEntry, after: Self) -> Self {
        match towers_over(&before, &after) {
            Some(Ordering::Greater) => before.with_after(|inner| Self::joined(inner, held, after)),
            Some(Ordering::Less) => after.with_before(|inner| Self::joined(before, held, inner)),
            _ => Self::over(before, held, after),
        }
    }

    fn with_after(self, change: impl FnOnce(Self) -> Self) -> Self {
        match self.top {
            None => change(Self::default()),
            Some(top) => Self::balanced(top.before, top.held, change(top.after)),
        }
    }

    fn with_before(self, change: impl FnOnce(Self) -> Self) -> Self {
        match self.top {
            None => change(Self::default()),
            Some(top) => Self::balanced(change(top.before), top.held, top.after),
        }
    }

    fn balanced(before: Self, held: RankedEntry, after: Self) -> Self {
        match towers_over(&before, &after) {
            Some(Ordering::Greater) => before.turned_after(held, after),
            Some(Ordering::Less) => after.turned_before(held, before),
            _ => Self::over(before, held, after),
        }
    }

    fn turned_after(self, held: RankedEntry, after: Self) -> Self {
        match self.top.map(|top| *top) {
            None => Self::over(Self::default(), held, after),
            Some(Entry {
                held: lower,
                before,
                after: inner,
                ..
            }) => match inner.top {
                Some(middle) if middle.height > before.height() => Self::over(
                    Self::over(before, lower, middle.before),
                    middle.held,
                    Self::over(middle.after, held, after),
                ),
                top => Self::over(before, lower, Self::over(Self { top }, held, after)),
            },
        }
    }

    fn turned_before(self, held: RankedEntry, before: Self) -> Self {
        match self.top.map(|top| *top) {
            None => Self::over(before, held, Self::default()),
            Some(Entry {
                held: upper,
                before: inner,
                after,
                ..
            }) => match inner.top {
                Some(middle) if middle.height > after.height() => Self::over(
                    Self::over(before, held, middle.before),
                    middle.held,
                    Self::over(middle.after, upper, after),
                ),
                top => Self::over(Self::over(before, held, Self { top }), upper, after),
            },
        }
    }

    fn over(before: Self, held: RankedEntry, after: Self) -> Self {
        let ranks = || {
            [before.top.as_deref(), after.top.as_deref()]
                .into_iter()
                .flatten()
        };
        let lowest_rank = ranks().map(|side| side.lowest_rank).min();
        let highest_rank = ranks().map(|side| side.highest_rank).max();
        Self {
            top: Some(Box::new(Entry {
                held,
                lowest_rank: lowest_rank.map_or(held.rank, |lowest| lowest.min(held.rank)),
                highest_rank: highest_rank.map_or(held.rank, |highest| highest.max(held.rank)),
                count: before
                    .count()
                    .saturating_add(after.count())
                    .saturating_add(1),
                height: before.height().max(after.height()).saturating_add(1),
                before,
                after,
            })),
        }
    }
}

fn towers_over(before: &RankedEntries, after: &RankedEntries) -> Option<Ordering> {
    let (before, after) = (before.height(), after.height());
    (before.abs_diff(after) > 1).then(|| before.cmp(&after))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::{RankedEntries, RankedEntry};

    fn listed(entries: &RankedEntries, into: &mut Vec<usize>) {
        if let Some(top) = &entries.top {
            assert!(top.before.height().abs_diff(top.after.height()) <= 1);
            listed(&top.before, into);
            into.push(top.held.rank);
            listed(&top.after, into);
        }
    }

    fn ranks_of(entries: &RankedEntries) -> Vec<usize> {
        let mut ranks = Vec::new();
        listed(entries, &mut ranks);
        assert_eq!(ranks.len(), entries.count());
        ranks
    }

    fn holding(ranks: &[usize]) -> RankedEntries {
        let entries: Vec<RankedEntry> = ranks
            .iter()
            .enumerate()
            .map(|(index, rank)| RankedEntry { index, rank: *rank })
            .collect();
        RankedEntries::in_order(&entries)
    }

    fn scattered(count: usize, below: usize, seed: usize) -> Vec<usize> {
        (0..count)
            .map(|place| (place * place * 7 + place * seed + seed) % 1_009 % below)
            .collect()
    }

    #[test]
    fn entries_split_and_joined_in_any_way_keep_their_order_and_stay_balanced() {
        for count in 0..90 {
            for (below, seed) in [(1, 3), (4, 11), (50, 17), (1_009, 23)] {
                let ranks = scattered(count, below, seed);
                for limit in [0, below / 3, below / 2, below] {
                    let first_above = ranks.iter().position(|rank| *rank > limit);
                    let (within, rest) = holding(&ranks).split_before_the_first_above(limit);
                    assert_eq!(within.count(), first_above.unwrap_or(count));
                    assert_eq!(ranks_of(&within.followed_by(rest)), ranks);

                    let behind = ranks
                        .iter()
                        .rposition(|rank| *rank <= limit)
                        .map_or(0, |last| last + 1);
                    let (rest, above) = holding(&ranks).split_behind_the_last_within(limit);
                    assert_eq!(rest.count(), behind);
                    let turned = [&ranks[behind..], &ranks[..behind]].concat();
                    assert_eq!(ranks_of(&above.followed_by(rest)), turned);
                }
            }
        }
    }

    #[test]
    fn entries_taken_from_either_end_leave_the_others_in_order_and_balanced() {
        let ranks = scattered(200, 1_009, 5);
        let (mut from_the_front, mut from_the_back) = (holding(&ranks), holding(&ranks));
        for taken in 1..=ranks.len() {
            let (first, rest) = from_the_front.without_first().unwrap();
            assert_eq!(first.rank, ranks[taken - 1]);
            assert_eq!(ranks_of(&rest), ranks[taken..]);
            from_the_front = rest;

            let (rest, last) = from_the_back.without_last().unwrap();
            assert_eq!(last.rank, ranks[ranks.len() - taken]);
            assert_eq!(ranks_of(&rest), ranks[..ranks.len() - taken]);
            from_the_back = rest;
        }
        assert_eq!(from_the_front.count() + from_the_back.count(), 0);
    }
}
