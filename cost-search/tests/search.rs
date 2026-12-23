#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::naive_bytecount
)]

use std::collections::BTreeSet;

use cost_search::projection::{Belief, Projection};
use cost_search::random_choices::RandomChoices;
use cost_search::recipe::{Piece, Recipe};
use cost_search::scan_cost::{Cost, CostNotMeasured, INSTRUCTIONS_A_UNIT_STANDS_FOR, RecipeMeter};
use cost_search::search::{Search, SearchFor, Searched};

const TRIES: u64 = 400;
const TRIES_TO_FIND_THE_SQUARE: u64 = 40;
const SEED: &str = "first line = one\nsecond line = {two, three}\nthird line = four\n";

struct ModelMeter {
    uncharged_square_of: Option<u8>,
}

fn cost(instructions: u64, units: u64, bytes: usize) -> Cost {
    Cost {
        instructions,
        units,
        objects: 1,
        kinds: BTreeSet::new(),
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
        let built = recipe.built(scale, most_bytes)?;
        let file = recipe.assembly.file(&built.parts);
        let bytes = u64::try_from(file.len()).unwrap();
        let marks = self.uncharged_square_of.map_or(0, |mark| {
            u64::try_from(file.iter().filter(|byte| **byte == mark).count()).unwrap()
        });
        Ok(cost(
            1_000_000 + bytes * INSTRUCTIONS_A_UNIT_STANDS_FOR + marks * marks * 20,
            1_000 + bytes,
            built.written,
        ))
    }
}

fn searched(uncharged_square_of: Option<u8>, tries: u64) -> Searched {
    let seed = Recipe::of_one_file(vec![Piece::Literal(SEED.as_bytes().to_vec())]);
    let mut meter = ModelMeter {
        uncharged_square_of,
    };
    Search::new(
        &mut meter,
        RandomChoices::from_seed(1),
        vec![seed.clone()],
        vec![seed],
    )
    .run(SearchFor::Tries(tries), |_| {})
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

#[test]
fn work_charged_as_it_grows_is_no_finding() {
    let searched = searched(None, TRIES);

    assert_eq!(searched.tries, TRIES);
    assert!(searched.findings.is_empty(), "{:?}", searched.findings);
}

#[test]
fn the_same_search_from_the_same_random_seed_makes_the_same_tries() {
    let (one, other) = (searched(None, TRIES), searched(None, TRIES));

    assert_eq!(one.behaviours, other.behaviours);
    assert_eq!(one.not_measured, other.not_measured);
}

fn projected(costs: [(u64, u64); 3]) -> Projection {
    let [first, second, third] = costs;
    let at = |(instructions, units): (u64, u64), bytes| cost(instructions, units, bytes);
    Projection::from_doublings(
        &[at(first, 1 << 14), at(second, 1 << 15), at(third, 1 << 16)],
        Belief::WhenProving,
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
