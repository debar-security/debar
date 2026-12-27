use std::cmp::Ordering;

use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::apple_disk_image::block_table::Run;

const LONGEST_SORTED_BY_INSERTION: usize = 6;
const LONGEST_SPLIT_AT_ITS_MIDDLE: usize = 7;
const LONGEST_SPLIT_AT_A_MEDIAN_OF_THREE: usize = 40;

pub struct SortedAsTheReferenceDoes<'w> {
    pub work: &'w WorkMeter,
}

enum StillToSort<'r> {
    Nothing,
    Both {
        smaller: &'r mut [Run],
        larger: &'r mut [Run],
    },
}

struct Split {
    below: usize,
    above: usize,
}

impl SortedAsTheReferenceDoes<'_> {
    pub fn sort(&self, runs: &mut [Run]) -> Result<(), InputError> {
        let mut waiting: Vec<&mut [Run]> = Vec::new();
        let mut rest = runs;
        loop {
            rest = match self.next_to_sort(rest)? {
                StillToSort::Both { smaller, larger } => {
                    waiting.push(larger);
                    smaller
                }
                StillToSort::Nothing => match waiting.pop() {
                    Some(next) => next,
                    None => return Ok(()),
                },
            };
        }
    }

    fn next_to_sort<'r>(&self, runs: &'r mut [Run]) -> Result<StillToSort<'r>, InputError> {
        if runs.len() <= LONGEST_SORTED_BY_INSERTION {
            self.sort_by_insertion(runs)?;
            return Ok(StillToSort::Nothing);
        }
        let pivot = self.pivot_of(runs)?;
        runs.swap(0, pivot);
        let Some(split) = self.split(runs)? else {
            self.sort_by_insertion(runs)?;
            return Ok(StillToSort::Nothing);
        };
        let above_starts_at = runs.len().saturating_sub(split.above);
        let (front, above) = runs.split_at_mut(above_starts_at);
        let below = front.get_mut(..split.below).unwrap_or_default();
        let (smaller, larger) = if below.len() < above.len() {
            (below, above)
        } else {
            (above, below)
        };
        Ok(StillToSort::Both { smaller, larger })
    }

    fn compared(&self, runs: &[Run], one: usize, other: usize) -> Result<Ordering, InputError> {
        self.work.charge_within_the_budget(1)?;
        let sector = |at: usize| runs.get(at).map(|run| run.first_sector);
        Ok(sector(one).cmp(&sector(other)))
    }

    fn sort_by_insertion(&self, runs: &mut [Run]) -> Result<(), InputError> {
        for next in 1..runs.len() {
            let mut at = next;
            while let Some(before) = at.checked_sub(1) {
                if self.compared(runs, before, at)? != Ordering::Greater {
                    break;
                }
                runs.swap(before, at);
                at = before;
            }
        }
        Ok(())
    }

    fn pivot_of(&self, runs: &[Run]) -> Result<usize, InputError> {
        let count = runs.len();
        let middle = count / 2;
        if count <= LONGEST_SPLIT_AT_ITS_MIDDLE {
            return Ok(middle);
        }
        let last = count.saturating_sub(1);
        if count <= LONGEST_SPLIT_AT_A_MEDIAN_OF_THREE {
            return self.median(runs, [0, middle, last]);
        }
        let step = count / 8;
        let twice = step.saturating_mul(2);
        let low = self.median(runs, [0, step, twice])?;
        let mid = self.median(
            runs,
            [
                middle.saturating_sub(step),
                middle,
                middle.saturating_add(step),
            ],
        )?;
        let high = self.median(
            runs,
            [last.saturating_sub(twice), last.saturating_sub(step), last],
        )?;
        self.median(runs, [low, mid, high])
    }

    fn median(&self, runs: &[Run], [a, b, c]: [usize; 3]) -> Result<usize, InputError> {
        let outer = self.compared(runs, a, c)?;
        let after_b = self.compared(runs, b, c)?;
        Ok(if self.compared(runs, a, b)? == Ordering::Less {
            match (after_b, outer) {
                (Ordering::Less, _) => b,
                (_, Ordering::Less) => c,
                _ => a,
            }
        } else {
            match (after_b, outer) {
                (Ordering::Greater, _) => b,
                (_, Ordering::Less) => a,
                _ => c,
            }
        })
    }

    fn split(&self, runs: &mut [Run]) -> Result<Option<Split>, InputError> {
        let count = runs.len();
        let mut anything_moved = false;
        let mut equal_in_front = 1usize;
        let mut low = 1usize;
        let mut high = count;
        let mut equal_behind_from = count;
        loop {
            while low < high {
                match self.compared(runs, low, 0)? {
                    Ordering::Greater => break,
                    Ordering::Equal => {
                        anything_moved = true;
                        runs.swap(equal_in_front, low);
                        equal_in_front = equal_in_front.saturating_add(1);
                    }
                    Ordering::Less => {}
                }
                low = low.saturating_add(1);
            }
            while low < high {
                let last = high.saturating_sub(1);
                match self.compared(runs, last, 0)? {
                    Ordering::Less => break,
                    Ordering::Equal => {
                        anything_moved = true;
                        equal_behind_from = equal_behind_from.saturating_sub(1);
                        runs.swap(last, equal_behind_from);
                    }
                    Ordering::Greater => {}
                }
                high = last;
            }
            if low >= high {
                break;
            }
            high = high.saturating_sub(1);
            runs.swap(low, high);
            anything_moved = true;
            low = low.saturating_add(1);
        }
        if !anything_moved {
            return Ok(None);
        }
        let below = low.saturating_sub(equal_in_front);
        let above = equal_behind_from.saturating_sub(low);
        swap_the_ends(runs, 0, low, equal_in_front.min(below));
        let behind = count.saturating_sub(equal_behind_from);
        swap_the_ends(runs, low, count, behind.min(above));
        Ok(Some(Split { below, above }))
    }
}

fn swap_the_ends(runs: &mut [Run], start: usize, end: usize, length: usize) {
    for step in 0..length {
        runs.swap(
            start.saturating_add(step),
            end.saturating_sub(length).saturating_add(step),
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::apple_disk_image::block_table::Holding;

    fn run(first_sector: u64, offset: u64) -> Run {
        Run {
            holding: Holding::Stored,
            first_sector,
            sectors: 1,
            offset,
            length: 0,
        }
    }

    fn sorted(sectors: impl Iterator<Item = u64>) -> Vec<Run> {
        let mut runs: Vec<Run> = (0..)
            .zip(sectors)
            .map(|(at, first)| run(first, at))
            .collect();
        let work = WorkMeter::unlimited();
        SortedAsTheReferenceDoes { work: &work }
            .sort(&mut runs)
            .unwrap();
        runs
    }

    #[test]
    fn equal_runs_are_left_in_the_order_the_reference_leaves_them_in() {
        let runs = sorted((0..24).map(|at| (at * 7) % 5));
        let order: Vec<u64> = runs.iter().map(|run| run.offset).collect();
        assert_eq!(
            order,
            [
                5, 10, 20, 0, 15, 23, 3, 8, 13, 18, 6, 16, 1, 21, 11, 9, 14, 4, 19, 12, 2, 7, 22,
                17
            ]
        );
    }

    #[test]
    fn a_long_table_is_sorted_in_every_order_it_comes_in() {
        const RUNS: u64 = 60_000;
        for scattered in [1, 7, 29_989, RUNS - 1] {
            let runs = sorted((0..RUNS).map(|at| (at * scattered) % RUNS));
            assert!(runs.is_sorted_by_key(|run| run.first_sector), "{scattered}");
        }
    }
}
