use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use crate::expression_search::{ExpressionSearchFailure, FirstMatch};
use crate::searched_work::SearchedWork;
use crate::work_meter::PARTS_OF_A_UNIT;

const PARTS_THE_FIRST_WAY_SPENDS_ALONE: u64 = 10_000 * PARTS_OF_A_UNIT;
const PARTS_OF_A_TURN: u64 = 1_000 * PARTS_OF_A_UNIT;
const PARTS_OF_A_LONG_TURN: u64 = 16_000 * PARTS_OF_A_UNIT;

pub(crate) type Search<'s> =
    Pin<&'s mut dyn Future<Output = Result<FirstMatch, ExpressionSearchFailure>>>;

pub(crate) struct WaysInTurn<const WAYS: usize> {
    parts_spent: [u64; WAYS],
    parts_of_a_turn: u64,
    a_part_counts_for: [u64; WAYS],
}

impl<const WAYS: usize> WaysInTurn<WAYS> {
    pub(crate) fn new() -> Self {
        Self::taking(PARTS_THE_FIRST_WAY_SPENDS_ALONE, PARTS_OF_A_TURN)
    }

    pub(crate) fn all_from_the_beginning(a_part_counts_for: [u64; WAYS]) -> Self {
        Self {
            a_part_counts_for,
            ..Self::taking(0, PARTS_OF_A_LONG_TURN)
        }
    }

    pub(crate) fn taking(parts_alone: u64, parts_of_a_turn: u64) -> Self {
        Self {
            parts_spent: std::array::from_fn(|way| if way == 0 { 0 } else { parts_alone }),
            parts_of_a_turn,
            a_part_counts_for: [1; WAYS],
        }
    }

    pub(crate) async fn first_to_answer(
        &mut self,
        mut ways: [Option<Search<'_>>; WAYS],
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        while let Some((
            Spending {
                spent,
                counts_for,
                way,
            },
            next_spent,
        )) = the_one_that_spent_least(
            self.parts_spent
                .iter_mut()
                .zip(self.a_part_counts_for)
                .zip(&mut ways)
                .map(|((spent, counts_for), way)| Spending {
                    spent,
                    counts_for,
                    way,
                }),
        ) {
            let Some(search) = way else { break };
            let before = searched.charged_parts();
            let behind = next_spent
                .and_then(|next| next.saturating_sub(*spent).checked_div(counts_for))
                .unwrap_or(0);
            let turn_of_all_ends_at = searched.end_of_the_turn();
            searched.turn_ends_at(
                before
                    .saturating_add(behind)
                    .saturating_add(self.parts_of_a_turn)
                    .min(turn_of_all_ends_at),
            );
            let ended = search
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            searched.turn_ends_at(turn_of_all_ends_at);
            let parts = searched.charged_parts().saturating_sub(before);
            *spent = spent.saturating_add(parts.saturating_mul(counts_for));
            match ended {
                Poll::Pending => {}
                Poll::Ready(Ok(FirstMatch::NotKnown)) => *way = None,
                Poll::Ready(ended) => return ended,
            }
            searched.next_turn().await;
        }
        Ok(FirstMatch::NotKnown)
    }
}

struct Spending<'t, 's> {
    spent: &'t mut u64,
    counts_for: u64,
    way: &'t mut Option<Search<'s>>,
}

fn the_one_that_spent_least<'t, 's: 't>(
    ways: impl Iterator<Item = Spending<'t, 's>>,
) -> Option<(Spending<'t, 's>, Option<u64>)> {
    let mut least: Option<Spending<'t, 's>> = None;
    let mut next: Option<u64> = None;
    for way in ways.filter(|one| one.way.is_some()) {
        let (less, more) = match least.take() {
            None => (way, None),
            Some(least) if *least.spent <= *way.spent => (least, Some(*way.spent)),
            Some(least) => {
                let more = *least.spent;
                (way, Some(more))
            }
        };
        least = Some(less);
        next = next.into_iter().chain(more).min();
    }
    least.map(|least| (least, next))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use std::cell::RefCell;
    use std::pin::pin;

    use super::{Search, WaysInTurn};
    use crate::expression_search::{ExpressionSearchFailure, FirstMatch, without_turns};
    use crate::searched_work::SearchedWork;
    use crate::work_meter::{ExpressionWork, WorkMeter};

    const WAYS: usize = 3;
    const A_STEP: ExpressionWork = ExpressionWork::SearchStarted;

    async fn answering(
        found: FirstMatch,
        steps: u64,
        (name, taken): (char, &RefCell<String>),
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        for _ in 0..steps {
            taken.borrow_mut().push(name);
            searched.expression_worked(A_STEP)?;
            searched.next_turn().await;
        }
        Ok(found)
    }

    fn taken_by(
        turns: &mut WaysInTurn<WAYS>,
        steps: [(FirstMatch, u64); WAYS],
    ) -> (Option<(usize, usize)>, String) {
        let work = WorkMeter::unlimited();
        let searched = SearchedWork::charging(&work);
        let taken = RefCell::new(String::new());
        let [first, second, third] = steps;
        let first = pin!(answering(first.0, first.1, ('a', &taken), &searched));
        let second = pin!(answering(second.0, second.1, ('b', &taken), &searched));
        let third = pin!(answering(third.0, third.1, ('c', &taken), &searched));
        let ways: [Option<Search<'_>>; WAYS] = [Some(first), Some(second), Some(third)];
        let first = without_turns(turns.first_to_answer(ways, &searched)).unwrap();
        let FirstMatch::Known(found) = first else {
            panic!("no way answered");
        };
        let taken = taken.borrow().clone();
        (found, taken)
    }

    #[test]
    fn the_first_goes_alone_for_its_share_and_then_each_spends_as_much_as_the_others() {
        let mut turns = WaysInTurn::taking(4 * A_STEP.parts(), 1);
        let one_of = |place| FirstMatch::Known(Some((place, place)));
        let (found, taken) = taken_by(&mut turns, [(one_of(1), 9), (one_of(2), 2), (one_of(3), 5)]);
        assert_eq!((found, taken.as_str()), (Some((2, 2)), "aaaaabccab"));

        let (found, taken) = taken_by(&mut turns, [(one_of(1), 9), (one_of(2), 9), (one_of(3), 1)]);
        assert_eq!(found, Some((3, 3)));
        assert!(taken.len() < 6, "{taken}");
    }

    #[test]
    fn a_way_that_cannot_tell_leaves_the_others_to_answer() {
        let mut turns = WaysInTurn::taking(0, 1);
        let (found, taken) = taken_by(
            &mut turns,
            [
                (FirstMatch::NotKnown, 1),
                (FirstMatch::Known(None), 3),
                (FirstMatch::NotKnown, 2),
            ],
        );
        assert_eq!(found, None);
        assert_eq!(taken.matches('b').count(), 3);
    }

    #[test]
    fn a_way_whose_parts_count_for_more_is_given_fewer_of_them() {
        let one_of = |place| FirstMatch::Known(Some((place, place)));
        let mut turns = WaysInTurn {
            a_part_counts_for: [4, 1, 1],
            ..WaysInTurn::taking(0, 1)
        };
        let (found, taken) = taken_by(
            &mut turns,
            [(one_of(1), 90), (one_of(2), 40), (FirstMatch::NotKnown, 0)],
        );
        assert_eq!(found, Some((2, 2)));
        assert!((8..14).contains(&taken.matches('a').count()), "{taken}");
    }
}
