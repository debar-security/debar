use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use debar_image::ICON_METRIC_POINTS;
use debar_matching::{ByteWork, IconSpread, MeasuredIcon, MeasuredPoint, WorkMeter};
use debar_platform::input::InputError;

use crate::executable_layout::windows_executable_icons::distance_from_gray::{
    Rounding, distance_from_gray,
};
use crate::executable_layout::windows_executable_icons::exact_power::whole_part;
use crate::executable_layout::windows_executable_icons::icon_scaling::ScaledIcon;

const COLOURED_ABOVE: u32 = 85;
const FULL_BALANCE: u32 = 100;
const COLOURED_SHARE_ABOVE: u32 = 5;
const EDGE_RANGE: u32 = 255;
const BLACK_AND_WHITE_EDGE_PICKS: usize = ICON_METRIC_POINTS * 2;
const NO_SUM_YET_LOWEST: u32 = u32::MAX;
const DISTANCE_COST_BYTES: u64 = 161_792;
const WINDOW_ITEM_COST_BYTES: u64 = 13;
const GRIDS: u64 = 3;

#[derive(Clone, Copy)]
struct Pixel {
    red: u32,
    green: u32,
    blue: u32,
}

impl Pixel {
    fn of(argb: u32) -> Self {
        Self {
            red: (argb >> 16) & 0xFF,
            green: (argb >> 8) & 0xFF,
            blue: argb & 0xFF,
        }
    }

    fn brightest(self) -> u32 {
        self.red.max(self.green).max(self.blue)
    }

    fn spread(self) -> u32 {
        self.brightest()
            .saturating_sub(self.red.min(self.green).min(self.blue))
    }

    fn saturation(self) -> u32 {
        let spread = self.spread();
        if spread == 0 {
            return 0;
        }
        spread
            .saturating_mul(255)
            .checked_div(self.brightest())
            .unwrap_or(0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wanted {
    Highest,
    Lowest,
}

struct Grid {
    window: usize,
    candidate_sums: Vec<(usize, usize, u32)>,
}

#[derive(Clone, Copy)]
struct Pick {
    sum: u32,
    x: usize,
    y: usize,
}

pub type Distances = BTreeMap<(u32, Rounding), f64>;

pub fn measured(
    icon: &ScaledIcon,
    rounding: Rounding,
    distances: &mut Distances,
    work: &WorkMeter,
) -> Result<MeasuredIcon, InputError> {
    let side = icon.side;
    let window = side / 4;
    work.charge_bytes_within_the_budget(ByteWork::Decoded, metric_pass_cost_bytes(side, window))?;
    let pixels: Vec<Pixel> = icon.pixels.iter().copied().map(Pixel::of).collect();
    let saturation_weights: Vec<u32> = pixels
        .iter()
        .map(|pixel| saturation_weight(*pixel))
        .collect();
    let lightness: Vec<u32> = pixels.iter().map(|pixel| pixel.brightest()).collect();
    let spread = colour_spread(&pixels, side);
    let saturated = Grid::of(side, window, &saturation_weights);
    let lit = Grid::of(side, window, &lightness);
    let edges = edge_map(icon, rounding, distances, work)?;
    let edge_grid = Grid::of(side, window, &edges);
    let black_and_white = spread.coloured_share == 0;
    let edge_picks = if black_and_white {
        BLACK_AND_WHITE_EDGE_PICKS
    } else {
        ICON_METRIC_POINTS
    };
    let edge = edge_grid.picks(edge_picks, Wanted::Highest);
    let no_edge = edge_grid.picks(edge_picks, Wanted::Lowest);
    let (colour, gray) = if black_and_white {
        let later_edges = later_three(&edge);
        let later_no_edges = later_three(&no_edge);
        let gray = std::array::from_fn(|index| {
            let (Some(no_edge_pick), Some(edge_pick)) =
                (later_no_edges.get(index), later_edges.get(index))
            else {
                return MeasuredPoint::default();
            };
            Pick {
                sum: no_edge_pick.sum,
                x: edge_pick.x,
                y: edge_pick.y,
            }
            .averaged(window)
        });
        (later_edges.map(|pick| pick.averaged(window)), gray)
    } else {
        (
            averaged(
                &saturated.picks(ICON_METRIC_POINTS, Wanted::Highest),
                window,
            ),
            averaged(&saturated.picks(ICON_METRIC_POINTS, Wanted::Lowest), window),
        )
    };
    Ok(MeasuredIcon {
        side: u32::try_from(side).unwrap_or(u32::MAX),
        colour,
        gray,
        bright: averaged(&lit.picks(ICON_METRIC_POINTS, Wanted::Highest), window),
        dark: averaged(&lit.picks(ICON_METRIC_POINTS, Wanted::Lowest), window),
        edge: averaged(&edge, window),
        no_edge: averaged(&no_edge, window),
        spread,
    })
}

fn saturation_weight(pixel: Pixel) -> u32 {
    let saturation = u64::from(pixel.saturation());
    let weighted = saturation
        .saturating_mul(saturation)
        .saturating_mul(u64::from(pixel.brightest()));
    u32::try_from(weighted.isqrt()).unwrap_or(u32::MAX)
}

fn colour_spread(pixels: &[Pixel], side: usize) -> IconSpread {
    let mut coloured = 0u32;
    let mut red = 0u32;
    let mut green = 0u32;
    let mut blue = 0u32;
    for pixel in pixels {
        if pixel.saturation() <= COLOURED_ABOVE || pixel.brightest() <= COLOURED_ABOVE {
            continue;
        }
        let spread = pixel.spread();
        let balance = |first: u32, second: u32| {
            FULL_BALANCE.saturating_sub(
                first
                    .abs_diff(second)
                    .saturating_mul(FULL_BALANCE)
                    .checked_div(spread)
                    .unwrap_or(0),
            )
        };
        coloured = coloured.saturating_add(1);
        red = red.saturating_add(balance(pixel.green, pixel.blue));
        green = green.saturating_add(balance(pixel.red, pixel.blue));
        blue = blue.saturating_add(balance(pixel.red, pixel.green));
    }
    let side = u32::try_from(side).unwrap_or(u32::MAX);
    let share = coloured
        .saturating_mul(FULL_BALANCE)
        .checked_div(side)
        .and_then(|per_row| per_row.checked_div(side))
        .unwrap_or(0);
    if share <= COLOURED_SHARE_ABOVE {
        return IconSpread::default();
    }
    IconSpread {
        red: red.checked_div(coloured).unwrap_or(0),
        green: green.checked_div(coloured).unwrap_or(0),
        blue: blue.checked_div(coloured).unwrap_or(0),
        coloured_share: share,
    }
}

fn edge_map(
    icon: &ScaledIcon,
    rounding: Rounding,
    distances: &mut Distances,
    work: &WorkMeter,
) -> Result<Vec<u32>, InputError> {
    let side = icon.side;
    let interior = 1..side.saturating_sub(1);
    let strength = edge_strengths(icon, rounding, distances, work)?;
    let strongest = strength.iter().copied().max().unwrap_or(0);
    let mut normalised = vec![0u32; side.saturating_mul(side)];
    for y in interior.clone() {
        for x in interior.clone() {
            let index = index_of(side, x, y);
            let value = if strongest == 0 {
                icon.pixels.get(index).map_or(0, |argb| argb & 0xFF)
            } else {
                strength.get(index).map_or(0, |value| {
                    u64::from(*value)
                        .saturating_mul(u64::from(EDGE_RANGE))
                        .checked_div(u64::from(strongest))
                        .and_then(|scaled| u32::try_from(scaled).ok())
                        .unwrap_or(0)
                })
            };
            if let Some(slot) = normalised.get_mut(index) {
                *slot = value;
            }
        }
    }
    Ok(blurred(&normalised, side))
}

fn distances_of(
    icon: &ScaledIcon,
    rounding: Rounding,
    distances: &mut Distances,
    work: &WorkMeter,
) -> Result<Vec<f64>, InputError> {
    let mut found = Vec::with_capacity(icon.pixels.len());
    for argb in &icon.pixels {
        let colour = argb & 0x00FF_FFFF;
        let distance = match distances.entry((colour, rounding)) {
            Entry::Occupied(known) => *known.get(),
            Entry::Vacant(unknown) => {
                work.charge_bytes_within_the_budget(ByteWork::Decoded, DISTANCE_COST_BYTES)?;
                let [_, red, green, blue] = colour.to_be_bytes();
                *unknown.insert(distance_from_gray(red, green, blue, rounding))
            }
        };
        found.push(distance);
    }
    Ok(found)
}

fn edge_strengths(
    icon: &ScaledIcon,
    rounding: Rounding,
    distances: &mut Distances,
    work: &WorkMeter,
) -> Result<Vec<u32>, InputError> {
    let side = icon.side;
    let distance = distances_of(icon, rounding, distances, work)?;
    let at = |x: usize, y: usize| {
        y.checked_mul(side)
            .and_then(|row| row.checked_add(x))
            .and_then(|index| distance.get(index))
            .copied()
            .unwrap_or(0.0)
    };
    let interior = 1..side.saturating_sub(1);
    let mut strength = vec![0u32; side.saturating_mul(side)];
    for y in interior.clone() {
        for x in interior.clone() {
            let (left, right) = (x.saturating_sub(1), x.saturating_add(1));
            let (up, down) = (y.saturating_sub(1), y.saturating_add(1));
            let mut across = at(left, up);
            across += at(left, y) * 2.0;
            across += at(left, down);
            across -= at(right, up);
            across -= at(right, y) * 2.0;
            across -= at(right, down);
            let mut vertical = at(left, up);
            vertical += at(x, up) * 2.0;
            vertical += at(right, up);
            vertical -= at(left, down);
            vertical -= at(x, down) * 2.0;
            vertical -= at(right, down);
            let magnitude = rounding
                .product_plus(across, across, vertical * vertical)
                .sqrt();
            let value = whole_part(magnitude)
                .and_then(|whole| u32::try_from(whole).ok())
                .unwrap_or(u32::MAX);
            if let Some(slot) = strength.get_mut(index_of(side, x, y)) {
                *slot = value;
            }
        }
    }
    Ok(strength)
}

fn blurred(edges: &[u32], side: usize) -> Vec<u32> {
    let value =
        |values: &[u32], x: usize, y: usize| values.get(index_of(side, x, y)).copied().unwrap_or(0);
    let interior = 1..side.saturating_sub(1);
    let mut across = vec![0u32; side.saturating_mul(side)];
    for y in interior.clone() {
        for x in interior.clone() {
            let sum = value(edges, x.saturating_sub(1), y)
                .saturating_add(value(edges, x, y).saturating_mul(2))
                .saturating_add(value(edges, x.saturating_add(1), y));
            if let Some(slot) = across.get_mut(index_of(side, x, y)) {
                *slot = sum / 4;
            }
        }
    }
    let mut result = vec![0u32; side.saturating_mul(side)];
    for y in interior.clone() {
        for x in interior.clone() {
            let sum = value(&result, x, y.saturating_sub(1))
                .saturating_add(value(&across, x, y).saturating_mul(2))
                .saturating_add(value(&across, x, y.saturating_add(1)));
            if let Some(slot) = result.get_mut(index_of(side, x, y)) {
                *slot = sum / 4;
            }
        }
    }
    result
}

impl Grid {
    fn of(side: usize, window: usize, values: &[u32]) -> Self {
        let rows = side.saturating_sub(window);
        let columns = side.saturating_sub(window).saturating_sub(1);
        let window_sum = |x: usize, y: usize| {
            (y..y.saturating_add(window))
                .flat_map(|row| {
                    (x..x.saturating_add(window)).map(move |column| index_of(side, column, row))
                })
                .map(|index| values.get(index).copied().unwrap_or(0))
                .fold(0u32, u32::saturating_add)
        };
        Self {
            window,
            candidate_sums: (0..rows)
                .flat_map(|y| (0..columns).map(move |x| (x, y)))
                .map(|(x, y)| (x, y, window_sum(x, y)))
                .collect(),
        }
    }

    fn picks(&self, count: usize, wanted: Wanted) -> Vec<Pick> {
        let mut picks: Vec<Pick> = Vec::with_capacity(count);
        for _ in 0..count {
            let mut best = Pick {
                sum: match wanted {
                    Wanted::Highest => 0,
                    Wanted::Lowest => NO_SUM_YET_LOWEST,
                },
                x: 0,
                y: 0,
            };
            for &(x, y, sum) in &self.candidate_sums {
                let better = match wanted {
                    Wanted::Highest => sum > best.sum,
                    Wanted::Lowest => sum < best.sum,
                };
                if better && !picks.iter().any(|earlier| self.overlaps(x, y, earlier)) {
                    best = Pick { sum, x, y };
                }
            }
            picks.push(best);
        }
        picks
    }

    fn overlaps(&self, x: usize, y: usize, earlier: &Pick) -> bool {
        x.saturating_add(self.window) > earlier.x
            && x < earlier.x.saturating_add(self.window)
            && y.saturating_add(self.window) > earlier.y
            && y < earlier.y.saturating_add(self.window)
    }
}

impl Pick {
    fn averaged(self, window: usize) -> MeasuredPoint {
        let area = u32::try_from(window.saturating_mul(window)).unwrap_or(u32::MAX);
        MeasuredPoint {
            average: self.sum.checked_div(area).unwrap_or(0),
            x: u32::try_from(self.x).unwrap_or(u32::MAX),
            y: u32::try_from(self.y).unwrap_or(u32::MAX),
        }
    }
}

fn averaged(picks: &[Pick], window: usize) -> [MeasuredPoint; ICON_METRIC_POINTS] {
    std::array::from_fn(|index| {
        picks
            .get(index)
            .map_or_else(MeasuredPoint::default, |pick| pick.averaged(window))
    })
}

fn later_three(picks: &[Pick]) -> [Pick; ICON_METRIC_POINTS] {
    std::array::from_fn(|index| {
        picks
            .get(index.saturating_add(ICON_METRIC_POINTS))
            .copied()
            .unwrap_or(Pick { sum: 0, x: 0, y: 0 })
    })
}

fn metric_pass_cost_bytes(side: usize, window: usize) -> u64 {
    let candidates = side
        .saturating_sub(window)
        .saturating_mul(side.saturating_sub(window).saturating_sub(1));
    let items =
        u64::try_from(candidates.saturating_mul(window.saturating_mul(window))).unwrap_or(u64::MAX);
    items
        .saturating_mul(GRIDS)
        .saturating_mul(WINDOW_ITEM_COST_BYTES)
}

const fn index_of(side: usize, x: usize, y: usize) -> usize {
    y.saturating_mul(side).saturating_add(x)
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::{Distances, Rounding, edge_strengths, index_of};
    use crate::executable_layout::windows_executable_icons::icon_scaling::ScaledIcon;

    const LEFT_COLOUR: u32 = 0xFF4D_AA16;
    const RIGHT_COLOUR: u32 = 0xFFBE_CD0E;
    const SIDE: usize = 32;
    const LAST_TWO_COLOUR_ROW: usize = 23;
    const HALF: usize = 16;
    const LAST_LEFT_COLUMN: usize = 15;

    fn two_colours_side_by_side() -> ScaledIcon {
        let pixels = (0..SIDE)
            .flat_map(|y| {
                (0..SIDE).map(move |x| match (y > LAST_TWO_COLOUR_ROW, x < HALF) {
                    (false, true) => LEFT_COLOUR,
                    (false, false) => RIGHT_COLOUR,
                    (true, true) => 0xFF00_0000,
                    (true, false) => 0xFFFF_FFFF,
                })
            })
            .collect();
        ScaledIcon { side: SIDE, pixels }
    }

    #[test]
    fn an_edge_strength_just_under_a_whole_number_is_cut_down_only_when_each_operation_is_rounded()
    {
        let icon = two_colours_side_by_side();
        let mut distances = Distances::new();
        let at_the_boundary = index_of(SIDE, LAST_LEFT_COLUMN, 10);
        let work = WorkMeter::unlimited();
        let each_rounded =
            edge_strengths(&icon, Rounding::EachOperation, &mut distances, &work).unwrap();
        let fused =
            edge_strengths(&icon, Rounding::FusedMultiplyAdd, &mut distances, &work).unwrap();
        assert_eq!(each_rounded[at_the_boundary], 23);
        assert_eq!(fused[at_the_boundary], 24);
    }
}
