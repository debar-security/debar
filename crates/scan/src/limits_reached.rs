use std::collections::BTreeMap;

use debar_formats::Limit;

use crate::peak_memory::{ROOM_A_GROWN_LIST_TAKES, widened};
use crate::report::{LayerId, LimitEvent, OmittedContent};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct WhatItTells {
    limit: Limit,
    declined_trust_only: bool,
    omitted: OmittedContent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ReachedAt {
    tells: WhatItTells,
    layer: LayerId,
}

impl ReachedAt {
    const fn of(event: LimitEvent) -> Self {
        let LimitEvent {
            limit,
            layer,
            declined_trust_only,
            omitted,
        } = event;
        Self {
            tells: WhatItTells {
                limit,
                declined_trust_only,
                omitted,
            },
            layer,
        }
    }

    const fn event(self) -> LimitEvent {
        LimitEvent {
            limit: self.tells.limit,
            layer: self.layer,
            declined_trust_only: self.tells.declined_trust_only,
            omitted: self.tells.omitted,
        }
    }
}

type TurnItWasReachedIn = usize;

pub(crate) const LIMIT_REACHED_BYTES: u64 = ROOM_A_GROWN_LIST_TAKES
    * widened(size_of::<(ReachedAt, TurnItWasReachedIn)>())
    + widened(size_of::<(TurnItWasReachedIn, LimitEvent)>());

#[derive(Debug, Default)]
pub(crate) struct LimitsReached {
    turns: BTreeMap<ReachedAt, TurnItWasReachedIn>,
}

impl LimitsReached {
    pub(crate) fn holds(&self, reached: LimitEvent) -> bool {
        self.turns.contains_key(&ReachedAt::of(reached))
    }

    pub(crate) fn holds_one_telling_the_same_as(&self, reached: LimitEvent) -> bool {
        let tells = ReachedAt::of(reached).tells;
        let anywhere = ReachedAt {
            tells,
            layer: LayerId(0),
        }..=ReachedAt {
            tells,
            layer: LayerId(u64::MAX),
        };
        self.turns.range(anywhere).next().is_some()
    }

    pub(crate) fn add(&mut self, reached: LimitEvent) {
        let turn = self.turns.len();
        self.turns.entry(ReachedAt::of(reached)).or_insert(turn);
    }

    pub(crate) fn any(&self, tells: impl Fn(&LimitEvent) -> bool) -> bool {
        self.turns.keys().any(|reached| tells(&reached.event()))
    }

    pub(crate) fn in_the_order_reached(self) -> Vec<LimitEvent> {
        let mut limits: Vec<(TurnItWasReachedIn, LimitEvent)> = self
            .turns
            .into_iter()
            .map(|(reached, turn)| (turn, reached.event()))
            .collect();
        limits.sort_unstable_by_key(|(turn, _)| *turn);
        limits.into_iter().map(|(_, reached)| reached).collect()
    }
}
