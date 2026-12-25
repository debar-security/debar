use std::cell::Cell;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use crate::expression_search::{ExpressionSearchFailure, FirstMatch};
use crate::searched_work::SearchedWork;
use crate::work_meter::PARTS_OF_A_UNIT;

pub(crate) const WAYS: usize = 4;
const PARTS_THE_FIRST_WAY_SPENDS_ALONE: u64 = 10_000 * PARTS_OF_A_UNIT;
const PARTS_OF_A_TURN: u64 = 1_000 * PARTS_OF_A_UNIT;
const PARTS_OF_A_TURN_THROUGH_PAGES: u64 = 16_000 * PARTS_OF_A_UNIT;

pub(crate) type Search<'s> =
    Pin<&'s mut dyn Future<Output = Result<FirstMatch, ExpressionSearchFailure>>>;

pub(crate) struct WaysInTurn {
    parts_spent: [u64; WAYS],
    parts_of_a_turn: u64,
}

impl WaysInTurn {
    pub(crate) const fn new() -> Self {
        Self::taking(PARTS_THE_FIRST_WAY_SPENDS_ALONE, PARTS_OF_A_TURN)
    }

    pub(crate) const fn through_pages() -> Self {
        Self::taking(0, PARTS_OF_A_TURN_THROUGH_PAGES)
    }

    pub(crate) const fn taking(parts_alone: u64, parts_of_a_turn: u64) -> Self {
        Self {
            parts_spent: [0, parts_alone, parts_alone, parts_alone],
            parts_of_a_turn,
        }
    }

    pub(crate) fn first_to_answer(
        &mut self,
        mut ways: [Option<Search<'_>>; WAYS],
        the_last_waits: &Cell<bool>,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let mut context = Context::from_waker(Waker::noop());
        while let Some((spent, way, next_spent)) = {
            let taking_turns = WAYS.saturating_sub(usize::from(the_last_waits.get()));
            the_one_that_spent_least(
                self.parts_spent
                    .iter_mut()
                    .zip(&mut ways)
                    .take(taking_turns),
            )
        } {
            let Some(search) = way else { break };
            let before = searched.charged_parts();
            let behind = next_spent.map_or(0, |next| next.saturating_sub(*spent));
            searched.turn_ends_at(
                before
                    .saturating_add(behind)
                    .saturating_add(self.parts_of_a_turn),
            );
            let ended = search.as_mut().poll(&mut context);
            *spent = spent.saturating_add(searched.charged_parts().saturating_sub(before));
            match ended {
                Poll::Pending => {}
                Poll::Ready(Ok(FirstMatch::NotKnown)) => *way = None,
                Poll::Ready(Ok(FirstMatch::Known(found))) => {
                    searched.turn_ends_at(u64::MAX);
                    return Ok(found);
                }
                Poll::Ready(Err(failure)) => return Err(failure),
            }
        }
        Err(ExpressionSearchFailure::Unsearchable)
    }
}

type Spending<'t, 's> = (&'t mut u64, &'t mut Option<Search<'s>>);

fn the_one_that_spent_least<'t, 's: 't>(
    ways: impl Iterator<Item = Spending<'t, 's>>,
) -> Option<(&'t mut u64, &'t mut Option<Search<'s>>, Option<u64>)> {
    let mut least: Option<Spending<'t, 's>> = None;
    let mut next: Option<u64> = None;
    for way in ways.filter(|(_, way)| way.is_some()) {
        let (less, more) = match least.take() {
            None => (way, None),
            Some(least) if *least.0 <= *way.0 => (least, Some(*way.0)),
            Some(least) => {
                let more = *least.0;
                (way, Some(more))
            }
        };
        least = Some(less);
        next = next.into_iter().chain(more).min();
    }
    least.map(|(spent, way)| (spent, way, next))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::pin::pin;

    use super::{Search, WAYS, WaysInTurn};
    use crate::expression_search::{ExpressionSearchFailure, FirstMatch};
    use crate::searched_work::SearchedWork;
    use crate::work_meter::{ExpressionWork, WorkMeter};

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
        turns: &mut WaysInTurn,
        steps: [(FirstMatch, u64); WAYS],
    ) -> (Option<(usize, usize)>, String) {
        let work = WorkMeter::unlimited();
        let searched = SearchedWork::charging(&work);
        let taken = RefCell::new(String::new());
        let the_last_waits = Cell::new(true);
        let [first, second, third, last] = steps;
        let first = pin!(answering(first.0, first.1, ('a', &taken), &searched));
        let second = pin!(answering(second.0, second.1, ('b', &taken), &searched));
        let third = pin!(async {
            let ended = answering(third.0, third.1, ('c', &taken), &searched).await;
            the_last_waits.set(false);
            ended
        });
        let last = pin!(answering(last.0, last.1, ('d', &taken), &searched));
        let ways: [Option<Search<'_>>; WAYS] = [Some(first), Some(second), Some(third), Some(last)];
        let found = turns
            .first_to_answer(ways, &the_last_waits, &searched)
            .unwrap();
        let taken = taken.borrow().clone();
        (found, taken)
    }

    #[test]
    fn the_first_goes_alone_for_its_share_and_then_each_spends_as_much_as_the_others() {
        let mut turns = WaysInTurn::taking(4 * A_STEP.parts(), 1);
        let one_of = |place| FirstMatch::Known(Some((place, place)));
        let (found, taken) = taken_by(
            &mut turns,
            [
                (one_of(1), 9),
                (one_of(2), 2),
                (one_of(3), 5),
                (one_of(4), 1),
            ],
        );
        assert_eq!((found, taken.as_str()), (Some((2, 2)), "aaaaabccab"));

        let (found, taken) = taken_by(
            &mut turns,
            [
                (one_of(1), 9),
                (one_of(2), 9),
                (one_of(3), 1),
                (one_of(4), 1),
            ],
        );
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
                (FirstMatch::NotKnown, 1),
            ],
        );
        assert_eq!(found, None);
        assert_eq!(taken.matches('b').count(), 3);
    }

    #[test]
    fn the_last_takes_no_turn_while_it_waits_and_then_catches_up() {
        let mut turns = WaysInTurn::taking(0, 1);
        let one_of = |place| FirstMatch::Known(Some((place, place)));
        let (found, taken) = taken_by(
            &mut turns,
            [
                (one_of(1), 20),
                (one_of(2), 20),
                (FirstMatch::NotKnown, 6),
                (one_of(4), 5),
            ],
        );
        assert_eq!(found, Some((4, 4)));
        let before = taken.split('d').next().unwrap();
        assert_eq!(before.matches('c').count(), 6);
        assert!(taken.contains("ddddd"), "{taken}");
    }
}
