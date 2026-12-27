#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::naive_bytecount
)]

use std::collections::BTreeSet;

use cost_search::projection::{Belief, Projection, Sought};
use cost_search::random_choices::RandomChoices;
use cost_search::recipe::{Piece, Recipe};
use cost_search::scan_cost::{Cost, CostNotMeasured, INSTRUCTIONS_A_UNIT_STANDS_FOR, RecipeMeter};
use cost_search::search::{Announcer, Finding, Search, SearchFor, Searched};

const TRIES: u64 = 400;
const TRIES_TO_FIND_THE_SQUARE: u64 = 40;
const SEED: &str = "first line = one\nsecond line = {two, three}\nthird line = four\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sight {
    Clear,
    CounterReadsNothing,
    EveryScanButTheFirstFails,
}

struct ModelMeter {
    sight: Sight,
    measured: u64,
    uncharged_square_of: Option<u8>,
    charged_for_nothing: Option<u8>,
}

fn cost(instructions: u64, units: u64, bytes: usize) -> Cost {
    Cost {
        instructions,
        units,
        objects: 1,
        kinds: BTreeSet::from(["Model".to_owned()]),
        kind_of_the_file: None,
        stopped_by_the_scan_time_limit: false,
        written: bytes,
        file_bytes: bytes,
    }
}

impl RecipeMeter for ModelMeter {
    fn cost_of(
        &mut self,
        recipe: &Recipe,
        scale: u32,
        most_bytes: usize,
    ) -> Result<Cost, CostNotMeasured> {
        self.measured += 1;
        if self.sight == Sight::EveryScanButTheFirstFails && self.measured > 1 {
            return Err(CostNotMeasured::ScanFailed("planted".to_owned()));
        }
        let built = recipe.built(scale, most_bytes)?;
        let file = recipe.assembly.file(&built.parts);
        let bytes = u64::try_from(file.len()).unwrap();
        let paid_for = self.charged_for_nothing.map_or(0, |mark| {
            u64::try_from(file.iter().filter(|byte| **byte == mark).count()).unwrap()
        });
        let marks = self.uncharged_square_of.map_or(0, |mark| {
            u64::try_from(file.iter().filter(|byte| **byte == mark).count()).unwrap()
        });
        if self.sight == Sight::CounterReadsNothing {
            return Ok(cost(0, 1_000 + bytes, built.written));
        }
        Ok(cost(
            1_000_000 + bytes * INSTRUCTIONS_A_UNIT_STANDS_FOR + marks * marks * 20,
            1_000 + bytes + paid_for * 200,
            built.written,
        ))
    }
}

#[derive(Default)]
struct Announced {
    last: Option<(Recipe, u32)>,
    findings: usize,
}

impl Announcer for Announced {
    fn about_to_measure(&mut self, recipe: &Recipe, scale: u32) {
        self.last = Some((recipe.clone(), scale));
    }

    fn found(&mut self, _finding: &Finding) {
        self.findings += 1;
    }
}

fn searched(uncharged_square_of: Option<u8>, tries: u64) -> Searched {
    searched_seeing(Sight::Clear, uncharged_square_of, tries)
}

fn searched_seeing(sight: Sight, uncharged_square_of: Option<u8>, tries: u64) -> Searched {
    let seed = Recipe::of_one_file(vec![Piece::Literal(SEED.as_bytes().to_vec())]);
    let mut meter = ModelMeter {
        sight,
        measured: 0,
        uncharged_square_of,
        charged_for_nothing: None,
    };
    Search::new(
        &mut meter,
        &mut Announced::default(),
        Sought::Dear,
        RandomChoices::from_seed(1),
        vec![seed.clone()],
        vec![seed],
    )
    .run(SearchFor::Tries(tries))
    .unwrap()
}

#[test]
fn work_that_grows_as_the_square_of_a_mark_is_found_and_shrunk_to_the_mark() {
    let searched = searched(Some(b'{'), TRIES_TO_FIND_THE_SQUARE);

    let written = searched
        .findings
        .first()
        .unwrap()
        .recipe
        .written_plainly(64, 1 << 20)
        .unwrap();
    let marks = written.iter().filter(|byte| **byte == b'{').count();
    assert!(
        marks * 10 >= written.len() * 9,
        "{}",
        String::from_utf8_lossy(&written)
    );
}

fn searched_for_cheap_files(charged_for_nothing: Option<u8>, tries: u64) -> Searched {
    let seed = Recipe::of_one_file(vec![Piece::Literal(SEED.as_bytes().to_vec())]);
    let mut meter = ModelMeter {
        sight: Sight::Clear,
        measured: 0,
        uncharged_square_of: None,
        charged_for_nothing,
    };
    Search::new(
        &mut meter,
        &mut Announced::default(),
        Sought::Cheap,
        RandomChoices::from_seed(1),
        vec![seed.clone()],
        vec![seed],
    )
    .run(SearchFor::Tries(tries))
    .unwrap()
}

#[test]
fn a_mark_charged_for_nothing_is_found_by_a_search_for_cheap_files_and_shrunk_to_the_mark() {
    let searched = searched_for_cheap_files(Some(b'{'), TRIES_TO_FIND_THE_SQUARE);

    let written = searched
        .findings
        .first()
        .unwrap()
        .recipe
        .written_plainly(64, 1 << 20)
        .unwrap();
    assert!(written.contains(&b'{'));
    assert!(written.len() < 64 * 16, "{}", written.escape_ascii());
}

#[test]
fn work_charged_as_it_grows_is_no_cheap_file() {
    let searched = searched_for_cheap_files(None, TRIES);

    assert_eq!(searched.tries, TRIES);
    assert!(searched.findings.is_empty(), "{:?}", searched.findings);
}

#[test]
fn a_charge_that_grows_without_work_passes_only_when_looking_for_cheap_files() {
    let costs = [
        (10_000_000, 1_000_000),
        (11_000_000, 2_000_000),
        (13_000_000, 4_000_000),
    ];

    assert!(projected_looking_for(Sought::Cheap, costs).passes_what_is_allowed());
    assert!(!projected_looking_for(Sought::Dear, costs).passes_what_is_allowed());
}

#[test]
fn a_large_charge_that_does_not_grow_is_no_cheap_file() {
    let costs = [(100_000, 100_000), (120_000, 100_001), (140_000, 100_002)];

    assert!(!projected_looking_for(Sought::Cheap, costs).passes_what_is_allowed());
}

#[test]
fn work_charged_as_it_grows_is_no_finding() {
    let searched = searched(None, TRIES);

    assert_eq!(searched.tries, TRIES);
    assert!(searched.findings.is_empty(), "{:?}", searched.findings);
}

#[test]
fn a_search_that_can_see_is_not_blind() {
    assert_eq!(searched(None, TRIES).blind_because(), None);
}

#[test]
fn a_counter_that_always_reads_nothing_makes_a_search_blind() {
    let searched = searched_seeing(Sight::CounterReadsNothing, Some(b'{'), TRIES);

    assert_eq!(
        searched.blind_because(),
        Some("the counter read no work over any scan")
    );
}

#[test]
fn scans_that_all_fail_but_the_first_make_a_search_blind() {
    let searched = searched_seeing(Sight::EveryScanButTheFirstFails, Some(b'{'), TRIES);

    assert_eq!(
        searched.blind_because(),
        Some("most of its tries could not be measured")
    );
}

#[test]
fn no_seeds_make_a_search_blind() {
    let mut meter = ModelMeter {
        sight: Sight::Clear,
        measured: 0,
        uncharged_square_of: None,
        charged_for_nothing: None,
    };
    let searched = Search::new(
        &mut meter,
        &mut Announced::default(),
        Sought::Dear,
        RandomChoices::from_seed(1),
        Vec::new(),
        Vec::new(),
    )
    .run(SearchFor::Tries(TRIES))
    .unwrap();

    assert!(searched.blind_because().is_some());
}

struct HangingMeter<'h> {
    hung_on: &'h mut Option<(Recipe, u32)>,
    before: u32,
}

impl RecipeMeter for HangingMeter<'_> {
    fn cost_of(
        &mut self,
        recipe: &Recipe,
        scale: u32,
        _most_bytes: usize,
    ) -> Result<Cost, CostNotMeasured> {
        if self.before == 0 {
            *self.hung_on = Some((recipe.clone(), scale));
            return Err(CostNotMeasured::Counter(std::io::Error::other("hung")));
        }
        self.before -= 1;
        Ok(cost(1_000_000, 100_000, 1_000))
    }
}

#[test]
fn a_recipe_is_announced_before_it_is_measured_so_one_that_never_ends_is_known() {
    let seed = Recipe::of_one_file(vec![Piece::Literal(SEED.as_bytes().to_vec())]);
    let mut hung_on = None;
    let mut announced = Announced::default();
    let ended = Search::new(
        &mut HangingMeter {
            hung_on: &mut hung_on,
            before: 7,
        },
        &mut announced,
        Sought::Dear,
        RandomChoices::from_seed(1),
        vec![seed.clone()],
        vec![seed],
    )
    .run(SearchFor::Tries(TRIES));

    assert!(ended.is_err());
    assert!(hung_on.is_some());
    assert_eq!(announced.last, hung_on);
}

#[test]
fn the_same_search_from_the_same_random_seed_makes_the_same_tries() {
    let (one, other) = (searched(None, TRIES), searched(None, TRIES));

    assert_eq!(one.behaviours, other.behaviours);
    assert_eq!(one.not_measured, other.not_measured);
}

fn projected(costs: [(u64, u64); 3]) -> Projection {
    projected_looking_for(Sought::Dear, costs)
}

fn projected_looking_for(sought: Sought, costs: [(u64, u64); 3]) -> Projection {
    let [first, second, third] = costs;
    let at = |(instructions, units): (u64, u64), bytes| cost(instructions, units, bytes);
    Projection::from_doublings(
        &[at(first, 1 << 14), at(second, 1 << 15), at(third, 1 << 16)],
        Belief::WhenProving,
        sought,
    )
}

#[test]
fn work_growing_as_the_square_while_its_charge_doubles_passes_what_is_allowed() {
    assert!(
        projected([
            (10_000_000, 100_000),
            (40_000_000, 200_000),
            (160_000_000, 400_000)
        ])
        .passes_what_is_allowed()
    );
}

#[test]
fn work_and_charge_growing_alike_within_twice_do_not_pass_what_is_allowed() {
    assert!(
        !projected([
            (10_000_000, 200_000),
            (40_000_000, 800_000),
            (160_000_000, 3_200_000)
        ])
        .passes_what_is_allowed()
    );
}

#[test]
fn work_far_past_its_charge_but_soon_over_does_not_pass_what_is_allowed() {
    assert!(
        !projected([(1_000_000, 10), (2_000_000, 20), (3_000_000, 30)]).passes_what_is_allowed()
    );
}
