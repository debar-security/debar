use std::cmp::Reverse;
use std::ops::Range;

use debar_image::{Digest, HashBucket, HashEntryId};

use crate::ranked_entries::{RankedEntries, RankedEntry};

pub fn entries_not_reported(bucket: &HashBucket) -> Vec<HashEntryId> {
    let entries = &bucket.entries_in_load_order;
    let mut by_digest: Vec<(LookupRank, usize)> = entries
        .iter()
        .enumerate()
        .map(|(index, (_, digest))| (lookup_rank(digest), index))
        .collect();
    by_digest.sort_unstable();

    let mut ranked = vec![0usize; entries.len()];
    let mut repeated = Vec::new();
    let mut start = 0usize;
    for (rank, same) in by_digest
        .chunk_by(|(one, _), (other, _)| one == other)
        .enumerate()
    {
        for (_, index) in same {
            if let Some(slot) = ranked.get_mut(*index) {
                *slot = rank;
            }
        }
        let end = start.saturating_add(same.len());
        if same.len() > 1
            && let Some(found_at) = place_looked_up(entries.len(), &(start..end))
        {
            repeated.push(Repeated { found_at, same });
        }
        start = end;
    }

    let places: Vec<usize> = repeated.iter().map(|digest| digest.found_at).collect();
    let reported = arranged_at(&places, &ranked);
    repeated
        .iter()
        .zip(reported)
        .flat_map(|(digest, reported)| {
            digest
                .same
                .iter()
                .filter(move |(_, index)| *index != reported)
        })
        .filter_map(|(_, index)| entries.get(*index).map(|(id, _)| *id))
        .filter(|id| !bucket.looked_up_beside.contains(id))
        .collect()
}

struct Repeated<'a> {
    found_at: usize,
    same: &'a [(LookupRank<'a>, usize)],
}

type LookupRank<'a> = (Reverse<u32>, &'a [u8]);

fn lookup_rank(digest: &Digest) -> LookupRank<'_> {
    let (leading_word, rest) = digest
        .bytes()
        .split_first_chunk::<4>()
        .map_or((0, digest.bytes()), |(word, rest)| {
            (u32::from_le_bytes(*word), rest)
        });
    (Reverse(leading_word), rest)
}

fn place_looked_up(count: usize, wanted: &Range<usize>) -> Option<usize> {
    let mut low = 0usize;
    let mut high = count.checked_sub(1)?;
    while low <= high {
        let middle = low.checked_add(high)? / 2;
        if middle < wanted.start {
            low = middle.checked_add(1)?;
        } else if middle < wanted.end {
            return Some(middle);
        } else {
            high = middle.checked_sub(1)?;
        }
    }
    None
}

struct Unarranged {
    start: usize,
    entries: RankedEntries,
}

fn arranged_at(places: &[usize], ranks_in_load_order: &[usize]) -> Vec<usize> {
    let entries: Vec<RankedEntry> = ranks_in_load_order
        .iter()
        .enumerate()
        .map(|(index, rank)| RankedEntry { index, rank: *rank })
        .collect();
    let mut arranged = vec![0usize; places.len()];
    let mut waiting = vec![Unarranged {
        start: 0,
        entries: RankedEntries::in_order(&entries),
    }];
    while let Some(Unarranged { start, entries }) = waiting.pop() {
        let end = start.saturating_add(entries.count());
        let first_wanted = places.partition_point(|place| *place < start);
        if places.get(first_wanted).is_none_or(|place| *place >= end) {
            continue;
        }
        let Some((pivot, others)) = entries.without_first() else {
            continue;
        };
        let (within, above) = parted_at(pivot.rank, others);
        let pivot_place = start.saturating_add(within.count());
        if let Ok(wanted) = places.binary_search(&pivot_place)
            && let Some(slot) = arranged.get_mut(wanted)
        {
            *slot = pivot.index;
        }
        waiting.push(Unarranged {
            start: pivot_place.saturating_add(1),
            entries: above,
        });
        if let Some((others, last)) = within.without_last() {
            waiting.push(Unarranged {
                start,
                entries: others.led_by(last),
            });
        }
    }
    arranged
}

fn parted_at(pivot_rank: usize, entries: RankedEntries) -> (RankedEntries, RankedEntries) {
    let mut within = RankedEntries::default();
    let mut above = RankedEntries::default();
    let mut unread = entries;
    loop {
        let (passed, rest) = unread.split_before_the_first_above(pivot_rank);
        within = within.followed_by(passed);
        let Some((moved_behind, rest)) = rest.without_first() else {
            return (within, above);
        };
        let (rest, already_behind) = rest.split_behind_the_last_within(pivot_rank);
        above = already_behind.followed_by(above.led_by(moved_behind));
        let Some((rest, moved_ahead)) = rest.without_last() else {
            return (within, above);
        };
        unread = rest.led_by(moved_ahead);
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::arranged_at;

    fn arranged_one_swap_at_a_time(ranks: &[usize]) -> Vec<usize> {
        let mut entries: Vec<(usize, usize)> = ranks.iter().copied().enumerate().collect();
        let mut ranges = vec![(0, entries.len())];
        while let Some((start, end)) = ranges.pop() {
            if end < start + 2 {
                continue;
            }
            let (mut reading, mut above) = (start + 1, end);
            while reading < above {
                if entries[reading].1 > entries[start].1 {
                    above -= 1;
                    entries.swap(reading, above);
                } else {
                    reading += 1;
                }
            }
            entries.swap(start, reading - 1);
            ranges.extend([(above, end), (start, reading - 1)]);
        }
        entries.into_iter().map(|(index, _)| index).collect()
    }

    fn assert_arranged_alike(ranks: &[usize]) {
        let places: Vec<usize> = (0..ranks.len()).collect();
        let swapped = arranged_one_swap_at_a_time(ranks);
        assert_eq!(arranged_at(&places, ranks), swapped, "{ranks:?}");
        for place in places {
            assert_eq!(arranged_at(&[place], ranks), [swapped[place]], "{ranks:?}");
        }
    }

    #[test]
    fn every_short_list_is_arranged_as_by_one_swap_at_a_time() {
        for count in 0..=6u32 {
            for written in 0..4usize.pow(count) {
                let ranks: Vec<usize> = (0..count)
                    .map(|place| written / 4usize.pow(place) % 4)
                    .collect();
                assert_arranged_alike(&ranks);
            }
        }
    }

    #[test]
    fn long_lists_of_every_order_are_arranged_as_by_one_swap_at_a_time() {
        const COUNT: usize = 150;
        let orders: [fn(usize) -> usize; 7] = [
            |_| 0,
            |place| place,
            |place| COUNT - place,
            |place| place.min(COUNT - place),
            |place| place % 2,
            |place| place * 7_919 % 31,
            |place| (place * place + 11) % 1_009,
        ];
        for order in orders {
            let ranks: Vec<usize> = (0..COUNT).map(order).collect();
            assert_arranged_alike(&ranks);
        }
    }
}
