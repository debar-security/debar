use std::ops::Range;

use super::held_decoder_planes::{Way, way_read_as_the_held_decoder_reads};
use super::random_jpegs::{Dice, densely_refined, mutate, near_the_clamps, of_any_shape};

const SEEDS_OF_ANY_SHAPE: Range<u64> = 0..12_000;
const SEEDS_OF_DENSE_REFINEMENT: Range<u64> = 0..6_000;
const SEEDS_NEAR_THE_CLAMPS: Range<u64> = 0..12_000;
const SEEDS_OF_DAMAGE: Range<u64> = 0..8_000;
const PICTURES_DAMAGED: u64 = 64;

#[derive(Default)]
struct Ways {
    by_luma: u64,
    by_every_colour: u64,
    corrupt: u64,
    held: u64,
    not_compared: u64,
}

impl Ways {
    fn count(seeds: Range<u64>, way_of: impl Fn(u64) -> Way) -> Self {
        let mut ways = Self::default();
        for seed in seeds {
            let count = match way_of(seed) {
                Way::TheLumaWhereNoChannelIsClamped => &mut ways.by_luma,
                Way::EveryColour => &mut ways.by_every_colour,
                Way::Corrupt => &mut ways.corrupt,
                Way::TheHeldDecoder => &mut ways.held,
                Way::NotComparedWhereTheHeldDecoderOverflows => &mut ways.not_compared,
            };
            *count = count.saturating_add(1);
        }
        println!(
            "by luma {}, by every colour {}, corrupt {}, left to the held decoder {}, overflowing {}",
            ways.by_luma, ways.by_every_colour, ways.corrupt, ways.held, ways.not_compared
        );
        ways
    }
}

#[test]
fn pictures_of_any_shape_get_the_held_decoders_plane() {
    let ways = Ways::count(SEEDS_OF_ANY_SHAPE, |seed| {
        way_read_as_the_held_decoder_reads(&format!("any shape {seed}"), &of_any_shape(seed))
    });
    assert!(ways.by_luma >= 200, "{}", ways.by_luma);
    assert!(ways.by_every_colour >= 1_000, "{}", ways.by_every_colour);
}

#[test]
fn densely_refined_progressive_pictures_get_the_held_decoders_plane() {
    let ways = Ways::count(SEEDS_OF_DENSE_REFINEMENT, |seed| {
        way_read_as_the_held_decoder_reads(&format!("dense {seed}"), &densely_refined(seed))
    });
    assert!(ways.by_every_colour >= 1_000, "{}", ways.by_every_colour);
}

#[test]
fn pictures_near_where_a_channel_is_clamped_get_the_held_decoders_plane() {
    let ways = Ways::count(SEEDS_NEAR_THE_CLAMPS, |seed| {
        way_read_as_the_held_decoder_reads(&format!("clamps {seed}"), &near_the_clamps(seed))
    });
    assert!(ways.by_luma >= 4_000, "{}", ways.by_luma);
}

#[test]
fn damaged_pictures_get_the_held_decoders_plane_or_none() {
    let whole: Vec<Vec<u8>> = (0..PICTURES_DAMAGED).map(near_the_clamps).collect();
    let ways = Ways::count(SEEDS_OF_DAMAGE, |seed| {
        let mut damaged = whole
            .iter()
            .cycle()
            .nth(usize::try_from(seed % PICTURES_DAMAGED).unwrap_or(0))
            .cloned()
            .unwrap_or_default();
        mutate(&mut Dice::seeded(seed), &mut damaged);
        way_read_as_the_held_decoder_reads(&format!("damaged {seed}"), &damaged)
    });
    assert!(ways.by_luma >= 1_500, "{}", ways.by_luma);
}
