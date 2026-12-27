use std::collections::{BTreeMap, BTreeSet};

use crate::projection::Projection;
use crate::random_choices::RandomChoices;
use crate::recipe::Recipe;
use crate::scan_cost::Cost;

const COMPARED_FOR_THE_WORST: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Behaviour {
    objects: u32,
    bytes_to_a_unit: u32,
    work_growth: i64,
    kinds: BTreeSet<String>,
}

impl Behaviour {
    #[must_use]
    pub fn of(cost: &Cost, projection: Projection) -> Self {
        let bytes = u64::try_from(cost.written).unwrap_or(u64::MAX);
        let units_in_a_kibibyte = cost
            .units
            .saturating_mul(1024)
            .checked_div(bytes)
            .unwrap_or(0);
        Self {
            objects: cost.objects.checked_ilog2().unwrap_or(0),
            bytes_to_a_unit: units_in_a_kibibyte.checked_ilog2().unwrap_or(0),
            work_growth: quarters(projection.growth_of_the_work),
            kinds: cost.kinds.clone(),
        }
    }
}

fn quarters(growth: f64) -> i64 {
    [2.25, 2.75, 3.5, 5.0]
        .iter()
        .map(|step| i64::from(growth > *step))
        .fold(0, i64::saturating_add)
}

#[derive(Debug, Clone)]
pub struct Elite {
    pub recipe: Recipe,
    pub projection: Projection,
}

#[derive(Debug, Default)]
pub struct Elites {
    held: BTreeMap<Behaviour, Elite>,
}

impl Elites {
    pub fn offer(&mut self, behaviour: Behaviour, elite: Elite) -> bool {
        let is_worse_than_held = self
            .held
            .get(&behaviour)
            .is_none_or(|held| elite.projection.score() > held.projection.score());
        if is_worse_than_held {
            self.held.insert(behaviour, elite);
        }
        is_worse_than_held
    }

    pub fn keep_only(&mut self, mut kept: impl FnMut(&Recipe) -> bool) {
        self.held.retain(|_, elite| kept(&elite.recipe));
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.held.len()
    }

    pub fn some_parent(&self, random: &mut RandomChoices) -> Option<&Recipe> {
        let compared = if random.one_in(2) {
            1
        } else {
            COMPARED_FOR_THE_WORST
        };
        (0..compared)
            .filter_map(|_| self.held.values().nth(random.below(self.held.len())))
            .max_by(|one, other| one.projection.score().total_cmp(&other.projection.score()))
            .map(|elite| &elite.recipe)
    }

    #[must_use]
    pub fn worst(&self) -> Option<&Elite> {
        self.held
            .values()
            .max_by(|one, other| one.projection.score().total_cmp(&other.projection.score()))
    }
}
