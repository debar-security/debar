use std::collections::BTreeSet;
use std::time::Duration;

use debar_platform::stopwatch::Stopwatch;

use crate::elites::{Behaviour, Elite, Elites};
use crate::found_stretches::FoundStretches;
use crate::moves::changed;
use crate::projection::{Belief, Projection, Sought};
use crate::random_choices::RandomChoices;
use crate::recipe::Recipe;
use crate::scan_cost::{Cost, CostNotMeasured, INSTRUCTIONS_A_UNIT_STANDS_FOR, RecipeMeter};
use crate::smallest_recipe::smallest;

const BYTES_AIMED_AT: usize = 2 * 1024;
const LARGER_BYTES_AIMED_AT: usize = 24 * 1024;
const TRIES_FOR_A_LARGER_ONE: usize = 16;
const LARGEST_WRITTEN_OVER_THE_AIM: usize = 16;
const LEAST_SCALE: u32 = 4;
const MOST_WORK_TO_START_A_TRY: u64 = 10_000_000;
const MOST_WORK_TO_START_WHILE_SHRINKING: u64 = 4_000_000;
const FROM_ANOTHER_FORMAT: usize = 6;
const FROM_A_FRESH_SEED: usize = 8;
const WORK_ENOUGH_TO_PROVE: u64 = 4_000_000_000;
const MOST_BYTES_TO_PROVE: usize = 32 * 1024 * 1024;
const DOUBLINGS_TO_PROVE: usize = 14;
const AIMS_WHILE_SHRINKING: [usize; 5] = [2 * 1024, 4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024];
const LONGEST_PROOF: Duration = Duration::from_secs(15);
const LONGEST_SHRINKING: Duration = Duration::from_secs(20);
const SCORE_A_SMALLER_RECIPE_MAY_LOSE: f64 = 2.0;

#[derive(Debug, Clone)]
pub struct Finding {
    pub recipe: Recipe,
    pub scale: u32,
    pub cost: Cost,
    pub projection: Projection,
}

#[derive(Debug)]
pub struct Searched {
    pub tries: u64,
    pub not_measured: u64,
    pub most_work_seen: u64,
    pub of_another_kind: u64,
    pub like_a_finding: u64,
    pub behaviours: BTreeSet<Behaviour>,
    pub kinds_opened: BTreeSet<String>,
    pub findings: Vec<Finding>,
    pub worst_not_a_finding: Option<Elite>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchFor {
    ATime(Duration),
    Tries(u64),
}

pub trait Announcer {
    fn about_to_measure(&mut self, recipe: &Recipe, scale: u32);

    fn found(&mut self, finding: &Finding);
}

pub struct Search<'m, M> {
    meter: &'m mut M,
    announcer: &'m mut dyn Announcer,
    sought: Sought,
    random: RandomChoices,
    seeds: Vec<Recipe>,
    donors: Vec<Recipe>,
    kinds_searched: BTreeSet<Option<String>>,
    elites: Elites,
    found: Vec<FoundStretches>,
    searched: Searched,
}

impl Searched {
    #[must_use]
    pub fn blind_because(&self) -> Option<&'static str> {
        let measuring = self.tries.saturating_sub(self.like_a_finding);
        if self.most_work_seen == 0 {
            Some("the counter read no work over any scan")
        } else if self.tries == 0 {
            Some("nothing was tried")
        } else if self.not_measured.saturating_mul(2) > measuring {
            Some("most of its tries could not be measured")
        } else if self.behaviours.is_empty() {
            Some("no try was kept, so nothing steered it")
        } else if self.kinds_opened.is_empty() {
            Some("no scan opened a file of any kind")
        } else {
            None
        }
    }
}

struct Doublings {
    scale: u32,
    costs: [Cost; 3],
}

impl<'m, M: RecipeMeter> Search<'m, M> {
    #[must_use]
    pub fn new(
        meter: &'m mut M,
        announcer: &'m mut dyn Announcer,
        sought: Sought,
        random: RandomChoices,
        seeds: Vec<Recipe>,
        donors: Vec<Recipe>,
    ) -> Self {
        Self {
            meter,
            announcer,
            sought,
            random,
            seeds,
            donors,
            kinds_searched: BTreeSet::new(),
            elites: Elites::default(),
            found: Vec::new(),
            searched: Searched {
                tries: 0,
                not_measured: 0,
                most_work_seen: 0,
                of_another_kind: 0,
                like_a_finding: 0,
                behaviours: BTreeSet::new(),
                kinds_opened: BTreeSet::new(),
                findings: Vec::new(),
                worst_not_a_finding: None,
            },
        }
    }

    pub fn run(mut self, length: SearchFor) -> Result<Searched, CostNotMeasured> {
        for seed in self.seeds.clone() {
            if let Ok(cost) = self.cost_of(&seed, 1, MOST_BYTES_TO_PROVE) {
                self.kinds_searched.insert(cost.kind_of_the_file);
            }
        }
        let watch = Stopwatch::start();
        while !self.is_over(length, &watch) {
            let Some(child) = self.some_child() else {
                break;
            };
            self.searched.tries = self.searched.tries.saturating_add(1);
            match self.tried(&child) {
                Ok(Some(finding)) => {
                    self.announcer.found(&finding);
                    self.searched.findings.push(finding);
                }
                Ok(None) => {}
                Err(CostNotMeasured::Counter(error)) => {
                    return Err(CostNotMeasured::Counter(error));
                }
                Err(_) => {
                    self.searched.not_measured = self.searched.not_measured.saturating_add(1);
                }
            }
        }
        self.searched.worst_not_a_finding = self.elites.worst().cloned();
        Ok(self.searched)
    }

    fn cost_of(
        &mut self,
        recipe: &Recipe,
        scale: u32,
        most_bytes: usize,
    ) -> Result<Cost, CostNotMeasured> {
        self.announcer.about_to_measure(recipe, scale);
        let cost = self.meter.cost_of(recipe, scale, most_bytes)?;
        self.searched.most_work_seen = self.searched.most_work_seen.max(cost.instructions);
        Ok(cost)
    }

    fn is_over(&self, length: SearchFor, watch: &Stopwatch) -> bool {
        match length {
            SearchFor::ATime(time) => watch.elapsed() >= time,
            SearchFor::Tries(tries) => self.searched.tries >= tries,
        }
    }

    fn some_child(&mut self) -> Option<Recipe> {
        let random = &mut self.random;
        let parent = if random.one_in(FROM_A_FRESH_SEED) {
            None
        } else {
            self.elites.some_parent(random).cloned()
        };
        let parent = match parent {
            Some(parent) => parent,
            None => random.one_of(&self.seeds)?.clone(),
        };
        let donor = if random.one_in(FROM_ANOTHER_FORMAT) {
            random.one_of(&self.donors)
        } else if random.one_in(2) {
            self.elites.some_parent(random)
        } else {
            random.one_of(&self.seeds)
        };
        let donor = donor.unwrap_or(&parent);
        Some(changed(&parent, donor, random))
    }

    fn tried(&mut self, child: &Recipe) -> Result<Option<Finding>, CostNotMeasured> {
        let aim = if self.random.one_in(TRIES_FOR_A_LARGER_ONE) {
            LARGER_BYTES_AIMED_AT
        } else {
            BYTES_AIMED_AT
        };
        let scale = scale_that_writes(child, aim)?;
        if self.found.iter().any(|found| found.fill(child, scale)) {
            self.searched.like_a_finding = self.searched.like_a_finding.saturating_add(1);
            return Ok(None);
        }
        let doublings = self.doublings(child, scale, aim, MOST_WORK_TO_START_A_TRY)?;
        let [_, _, largest] = &doublings.costs;
        if !self.kinds_searched.contains(&largest.kind_of_the_file) {
            self.searched.of_another_kind = self.searched.of_another_kind.saturating_add(1);
            return Ok(None);
        }
        let projection =
            Projection::from_doublings(&doublings.costs, Belief::WhileSearching, self.sought);
        self.keep(child, &doublings, projection);
        if !projection.passes_what_is_allowed() {
            return Ok(None);
        }
        let proved = self.proved(child, doublings)?;
        self.elites.keep_only(|recipe| recipe != child);
        if proved.projection.passes_what_is_allowed() {
            Ok(self.recorded(proved))
        } else {
            Ok(None)
        }
    }

    fn keep(&mut self, child: &Recipe, doublings: &Doublings, projection: Projection) {
        let [_, _, largest] = &doublings.costs;
        let behaviour = Behaviour::of(largest, projection);
        self.searched
            .kinds_opened
            .extend(largest.kinds.iter().cloned());
        self.searched.behaviours.insert(behaviour.clone());
        self.elites.offer(
            behaviour,
            Elite {
                recipe: child.clone(),
                projection,
            },
        );
    }

    fn doublings(
        &mut self,
        recipe: &Recipe,
        wanted: u32,
        aim: usize,
        most_work_to_start: u64,
    ) -> Result<Doublings, CostNotMeasured> {
        let most = aim.saturating_mul(LARGEST_WRITTEN_OVER_THE_AIM);
        let mut scale = if recipe.assembly.decodes_far_more_than_is_written() {
            self.affordable(recipe, wanted, most, most_work_to_start)?
        } else {
            wanted
        };
        let mut first = self.cost_of(recipe, scale, most)?;
        while first.instructions > most_work_to_start && scale > LEAST_SCALE {
            scale = (scale >> 2).max(LEAST_SCALE);
            first = self.cost_of(recipe, scale, most)?;
        }
        let second = self.cost_of(recipe, scale.saturating_mul(2), most)?;
        let third = self.cost_of(recipe, scale.saturating_mul(4), most)?;
        Ok(Doublings {
            scale,
            costs: [first, second, third],
        })
    }

    fn affordable(
        &mut self,
        recipe: &Recipe,
        wanted: u32,
        most_bytes: usize,
        most_work: u64,
    ) -> Result<u32, CostNotMeasured> {
        let once = self.cost_of(recipe, 1, most_bytes)?.instructions;
        let twice = self.cost_of(recipe, 2, most_bytes)?.instructions;
        let copies = most_work
            .saturating_sub(once)
            .checked_div(twice.saturating_sub(once))
            .and_then(|copies| u32::try_from(copies).ok())
            .unwrap_or(wanted);
        Ok(copies.clamp(1, wanted.max(1)))
    }

    fn proved(&mut self, recipe: &Recipe, start: Doublings) -> Result<Finding, CostNotMeasured> {
        let watch = Stopwatch::start();
        let mut scale = start.scale.saturating_mul(4);
        let mut costs = start.costs;
        let mut projection = Projection::from_doublings(&costs, Belief::WhenProving, self.sought);
        for _ in 0..DOUBLINGS_TO_PROVE {
            let [_, second, third] = &costs;
            let is_enough = third.instructions >= WORK_ENOUGH_TO_PROVE
                || third.stopped_by_the_scan_time_limit
                || (self.sought == Sought::Cheap
                    && third.units.saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR)
                        >= WORK_ENOUGH_TO_PROVE);
            if is_enough || !projection.passes_what_is_allowed() || watch.elapsed() > LONGEST_PROOF
            {
                break;
            }
            let next = self.cost_of(recipe, scale.saturating_mul(2), MOST_BYTES_TO_PROVE);
            let next = match next {
                Ok(next) => next,
                Err(CostNotMeasured::Counter(error)) => {
                    return Err(CostNotMeasured::Counter(error));
                }
                Err(_) => break,
            };
            scale = scale.saturating_mul(2);
            costs = [second.clone(), third.clone(), next];
            projection = Projection::from_doublings(&costs, Belief::WhenProving, self.sought);
        }
        let [_, _, cost] = costs;
        Ok(Finding {
            recipe: recipe.clone(),
            scale,
            cost,
            projection,
        })
    }

    fn recorded(&mut self, finding: Finding) -> Option<Finding> {
        let Some(unexplained) = self.unexplained(&finding.recipe) else {
            self.leave_out_what_is_found();
            return None;
        };
        let shrunk = self.shrunk(&unexplained);
        let smaller = scale_that_writes(&shrunk, BYTES_AIMED_AT)
            .map_err(CostNotMeasured::from)
            .and_then(|scale| {
                let doublings =
                    self.doublings(&shrunk, scale, BYTES_AIMED_AT, MOST_WORK_TO_START_A_TRY)?;
                self.proved(&shrunk, doublings)
            });
        let finding = match smaller {
            Ok(smaller) if smaller.projection.passes_what_is_allowed() => smaller,
            Ok(_) | Err(_) => finding,
        };
        let scale = scale_that_writes(&finding.recipe, BYTES_AIMED_AT).unwrap_or(LEAST_SCALE);
        let stretches = FoundStretches::of(&finding.recipe, scale);
        let known = self
            .found
            .iter_mut()
            .find(|found| found.are_the_stretches_of(&stretches));
        let is_new = known.is_none();
        match known {
            Some(known) => known.recognise_thinner_ones(),
            None => self.found.push(stretches),
        }
        self.leave_out_what_is_found();
        is_new.then_some(finding)
    }

    fn unexplained(&mut self, recipe: &Recipe) -> Option<Recipe> {
        let mut unexplained = recipe.clone();
        for at in 0..self.found.len() {
            let without = self.found.get(at)?.removed_from(&unexplained);
            if without == unexplained {
                continue;
            }
            let still_costs = AIMS_WHILE_SHRINKING.iter().any(|aim| {
                self.projected_at(&without, *aim)
                    .is_some_and(Projection::passes_what_is_allowed)
            });
            if !still_costs {
                self.found.get_mut(at)?.recognise_thinner_ones();
                return None;
            }
            unexplained = without;
        }
        Some(unexplained)
    }

    fn leave_out_what_is_found(&mut self) {
        let found = &self.found;
        self.elites.keep_only(|recipe| {
            let scale = scale_that_writes(recipe, BYTES_AIMED_AT).unwrap_or(LEAST_SCALE);
            !found.iter().any(|found| found.fill(recipe, scale))
        });
    }

    fn shrunk(&mut self, recipe: &Recipe) -> Recipe {
        for aim in AIMS_WHILE_SHRINKING {
            let Some(whole) = self.projected_at(recipe, aim) else {
                continue;
            };
            if !whole.passes_what_is_allowed() {
                continue;
            }
            let least = whole.score() - SCORE_A_SMALLER_RECIPE_MAY_LOSE;
            let watch = Stopwatch::start();
            return smallest(recipe.clone(), |candidate| {
                watch.elapsed() < LONGEST_SHRINKING
                    && candidate.grows()
                    && self.projected_at(candidate, aim).is_some_and(|projection| {
                        projection.passes_what_is_allowed() && projection.score() >= least
                    })
            });
        }
        recipe.clone()
    }

    fn projected_at(&mut self, recipe: &Recipe, aim: usize) -> Option<Projection> {
        let scale = scale_that_writes(recipe, aim).ok()?;
        let doublings = self
            .doublings(recipe, scale, aim, MOST_WORK_TO_START_WHILE_SHRINKING)
            .ok()?;
        Some(Projection::from_doublings(
            &doublings.costs,
            Belief::WhenProving,
            self.sought,
        ))
    }
}

pub fn scale_that_writes(recipe: &Recipe, bytes: usize) -> Result<u32, crate::recipe::TooLarge> {
    let most = bytes.saturating_mul(LARGEST_WRITTEN_OVER_THE_AIM);
    let once = recipe.built(1, most)?.written;
    let twice = recipe.built(2, most)?.written;
    let grown = twice.saturating_sub(once).max(1);
    let fixed = once.saturating_sub(grown);
    let copies = bytes
        .saturating_sub(fixed)
        .checked_div(grown)
        .unwrap_or_default();
    Ok(u32::try_from(copies).unwrap_or(u32::MAX).max(LEAST_SCALE))
}
