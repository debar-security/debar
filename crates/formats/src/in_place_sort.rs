const FIRST_RUN_LENGTH: usize = 20;

pub fn sort_stably_in_place<T, K: Ord>(items: &mut [T], key: &impl Fn(&T) -> K) {
    let length = items.len();
    let mut start = 0;
    while start < length {
        let end = start.saturating_add(FIRST_RUN_LENGTH).min(length);
        if let Some(run) = items.get_mut(start..end) {
            insertion_sort(run, key);
        }
        start = end;
    }
    let mut width = FIRST_RUN_LENGTH;
    while width < length {
        let mut start: usize = 0;
        while let Some(middle) = start.checked_add(width).filter(|middle| *middle < length) {
            let end = middle.saturating_add(width).min(length);
            if let Some(pair) = items.get_mut(start..end) {
                merge(pair, middle.saturating_sub(start), key);
            }
            start = end;
        }
        width = width.saturating_mul(2);
    }
}

fn insertion_sort<T, K: Ord>(run: &mut [T], key: &impl Fn(&T) -> K) {
    for next in 1..run.len() {
        let mut at = next;
        while let Some(before) = at.checked_sub(1) {
            if !comes_before(run, at, before, key) {
                break;
            }
            run.swap(at, before);
            at = before;
        }
    }
}

fn merge<T, K: Ord>(items: &mut [T], middle: usize, key: &impl Fn(&T) -> K) {
    let length = items.len();
    if middle == 0 || middle >= length {
        return;
    }
    if middle == 1 {
        let to = first_where_not(middle, length, |at| comes_before(items, at, 0, key));
        if let Some(moved) = items.get_mut(..to) {
            moved.rotate_left(1);
        }
        return;
    }
    if length.saturating_sub(middle) == 1 {
        let to = first_where_not(0, middle, |at| !comes_before(items, middle, at, key));
        if let Some(moved) = items.get_mut(to..) {
            moved.rotate_right(1);
        }
        return;
    }
    let half = length / 2;
    let both = half.saturating_add(middle);
    let (low, high) = if middle > half {
        (both.saturating_sub(length), half)
    } else {
        (0, middle)
    };
    let last = both.saturating_sub(1);
    let start = first_where_not(low, high, |at| {
        !comes_before(items, last.saturating_sub(at), at, key)
    });
    let end = both.saturating_sub(start);
    if start < middle
        && middle < end
        && let Some(swapped) = items.get_mut(start..end)
    {
        swapped.rotate_left(middle.saturating_sub(start));
    }
    if start > 0
        && start < half
        && let Some(lower) = items.get_mut(..half)
    {
        merge(lower, start, key);
    }
    if half < end
        && end < length
        && let Some(upper) = items.get_mut(half..)
    {
        merge(upper, end.saturating_sub(half), key);
    }
}

fn first_where_not(from: usize, to: usize, holds: impl Fn(usize) -> bool) -> usize {
    let (mut low, mut high) = (from, to);
    while low < high {
        let at = low.saturating_add(high.saturating_sub(low) / 2);
        if holds(at) {
            low = at.saturating_add(1);
        } else {
            high = at;
        }
    }
    low
}

fn comes_before<T, K: Ord>(items: &[T], at: usize, other: usize, key: &impl Fn(&T) -> K) -> bool {
    match (items.get(at), items.get(other)) {
        (Some(item), Some(other)) => key(item) < key(other),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;

    fn numbered(length: usize, keys: u64, seed: u64) -> Vec<(u64, usize)> {
        let mut state = seed;
        (0..length)
            .map(|position| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                ((state >> 33) % keys, position)
            })
            .collect()
    }

    #[test]
    fn sorting_in_place_gives_the_order_a_stable_sort_gives() {
        for length in [0, 1, 2, 3, 19, 20, 21, 40, 41, 100, 1000, 4097] {
            for keys in [1, 2, 7, 1000, u64::MAX] {
                let mut sorted = numbered(length, keys, u64::try_from(length).unwrap_or(0) ^ keys);
                let mut expected = sorted.clone();
                expected.sort_by_key(|(key, _)| *key);

                sort_stably_in_place(&mut sorted, &|(key, _): &(u64, usize)| *key);

                assert_eq!(sorted, expected, "{length} items of {keys} keys");
            }
        }
    }
}
