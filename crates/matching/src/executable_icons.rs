use debar_image::{
    ICON_METRIC_POINTS, IconGroup, IconGroupNames, IconGroups, IconMetrics, IconPoint,
    IconSignature,
};
use debar_platform::input::InputError;

use crate::held_lists::{list_bytes, widened};
use crate::work_meter::{ByteWork, WorkMeter};

const BRIGHTNESS_RANGE: u32 = 255;
const COLOUR_RANGE: u32 = 4072;
const AVERAGE_TOLERANCE_DIVISOR: u32 = 5;
const FULL_SCORE: u32 = 100;
const DISTANCE_PENALTY: u32 = 60;
const SPREAD_PENALTY: u32 = 10;
const SPREAD_VALUES: u32 = 4;
const SCORE_DIVISOR: u32 = 6;
const BLACK_AND_WHITE_THRESHOLD: u32 = 70;
const LARGEST_SIZE_THRESHOLD: u32 = 64;
const THRESHOLD_PER_SMALLER_SIZE: u32 = 4;
const LARGEST_SIZE_BUCKET: u32 = 2;
const PIXELS_PER_SIZE_STEP: u32 = 8;
const SMALLEST_SIZE_STEPS: u32 = 2;
const COMPARISON_COST_BYTES: u64 = 4096;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MeasuredPoint {
    pub average: u32,
    pub x: u32,
    pub y: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IconSpread {
    pub red: u32,
    pub green: u32,
    pub blue: u32,
    pub coloured_share: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MeasuredIcon {
    pub side: u32,
    pub colour: [MeasuredPoint; ICON_METRIC_POINTS],
    pub gray: [MeasuredPoint; ICON_METRIC_POINTS],
    pub bright: [MeasuredPoint; ICON_METRIC_POINTS],
    pub dark: [MeasuredPoint; ICON_METRIC_POINTS],
    pub edge: [MeasuredPoint; ICON_METRIC_POINTS],
    pub no_edge: [MeasuredPoint; ICON_METRIC_POINTS],
    pub spread: IconSpread,
}

pub struct IconLikeness {
    signatures: IconGroups,
    icons: Option<Vec<MeasuredIcon>>,
    alike: Vec<Option<bool>>,
}

impl IconLikeness {
    #[must_use]
    pub fn of(signatures: IconGroups) -> Self {
        let alike = vec![None; signatures.signatures.len()];
        Self {
            signatures,
            icons: None,
            alike,
        }
    }

    #[must_use]
    pub fn names_a_signature(&self, named: IconGroupNames<&[u8]>) -> bool {
        let Some((first, second)) = self.choices(named) else {
            return false;
        };
        self.signatures.signatures.iter().any(|signature| {
            first.admits(signature.first_group) && second.admits(signature.second_group)
        })
    }

    #[must_use]
    pub const fn has_icons(&self) -> bool {
        self.icons.is_some()
    }

    #[must_use]
    pub fn held_bytes(&self) -> u64 {
        let IconGroups {
            first,
            second,
            signatures,
        } = &self.signatures;
        let names = first.iter().chain(second).map(list_bytes).chain(
            signatures
                .iter()
                .map(|signature| widened(signature.name.capacity())),
        );
        [
            list_bytes(first),
            list_bytes(second),
            list_bytes(signatures),
            list_bytes(&self.alike),
            self.icons.as_ref().map_or(0, list_bytes),
        ]
        .into_iter()
        .chain(names)
        .fold(0, u64::saturating_add)
    }

    pub fn set_icons(&mut self, icons: Vec<MeasuredIcon>) {
        self.icons = Some(icons);
        self.alike.fill(None);
    }

    pub fn any_alike(
        &mut self,
        named: IconGroupNames<&[u8]>,
        work: &WorkMeter,
    ) -> Result<bool, InputError> {
        let Some((first, second)) = self.choices(named) else {
            return Ok(false);
        };
        let admitted = |signature: &IconSignature| {
            first.admits(signature.first_group) && second.admits(signature.second_group)
        };
        if self
            .signatures
            .signatures
            .iter()
            .zip(&self.alike)
            .any(|(signature, alike)| *alike == Some(true) && admitted(signature))
        {
            return Ok(true);
        }
        let icons = self.icons.as_deref().unwrap_or_default();
        for (signature, alike) in self.signatures.signatures.iter().zip(&mut self.alike) {
            if !(first.admits(signature.first_group) && second.admits(signature.second_group)) {
                continue;
            }
            if let Some(known) = *alike {
                if known {
                    return Ok(true);
                }
                continue;
            }
            let bucket = size_bucket(u32::from(signature.metrics.edge_length));
            for icon in icons.iter().filter(|icon| size_bucket(icon.side) == bucket) {
                work.charge_bytes_within_the_budget(ByteWork::Decoded, COMPARISON_COST_BYTES)?;
                if similar_enough(icon, &signature.metrics) {
                    *alike = Some(true);
                    return Ok(true);
                }
            }
            *alike = Some(false);
        }
        Ok(false)
    }

    fn choices(&self, named: IconGroupNames<&[u8]>) -> Option<(GroupChoice, GroupChoice)> {
        if self.signatures.first.is_empty() || self.signatures.second.is_empty() {
            return None;
        }
        Some((
            GroupChoice::of(named.first, &self.signatures.first),
            GroupChoice::of(named.second, &self.signatures.second),
        ))
    }
}

#[derive(Clone, Copy)]
enum GroupChoice {
    Every,
    Only(u16),
    Nothing,
}

impl GroupChoice {
    fn of(wanted: Option<IconGroup<&[u8]>>, group_names: &[Vec<u8>]) -> Self {
        let Some(IconGroup::Named(wanted)) = wanted else {
            return Self::Every;
        };
        group_names
            .iter()
            .position(|name| name.as_slice() == wanted)
            .and_then(|index| u16::try_from(index).ok())
            .map_or(Self::Nothing, Self::Only)
    }

    fn admits(self, group: u16) -> bool {
        match self {
            Self::Every => true,
            Self::Only(chosen) => chosen == group,
            Self::Nothing => false,
        }
    }
}

const fn size_bucket(side: u32) -> u32 {
    (side / PIXELS_PER_SIZE_STEP).saturating_sub(SMALLEST_SIZE_STEPS)
}

fn similar_enough(icon: &MeasuredIcon, signature: &IconMetrics) -> bool {
    let reach = PointReach::of(icon.side);
    let signature_spread = IconSpread {
        red: u32::from(signature.red_sum),
        green: u32::from(signature.green_sum),
        blue: u32::from(signature.blue_sum),
        coloured_share: u32::from(signature.colour_count),
    };
    if icon.spread.coloured_share == 0 && signature_spread.coloured_share == 0 {
        return black_and_white_confidence(icon, signature, reach) >= BLACK_AND_WHITE_THRESHOLD;
    }
    let threshold = LARGEST_SIZE_THRESHOLD.saturating_add(
        THRESHOLD_PER_SMALLER_SIZE
            .saturating_mul(LARGEST_SIZE_BUCKET.saturating_sub(size_bucket(icon.side))),
    );
    colour_confidence(icon, signature, signature_spread, reach) >= threshold
}

fn black_and_white_confidence(
    icon: &MeasuredIcon,
    signature: &IconMetrics,
    reach: PointReach,
) -> u32 {
    let edge = reach.score(
        &joined(&icon.edge, &icon.colour),
        &joined(&points(&signature.edge), &points(&signature.colour)),
        BRIGHTNESS_RANGE,
    );
    let no_edge = reach.score(
        &joined(&icon.no_edge, &icon.gray),
        &joined(&points(&signature.no_edge), &points(&signature.gray)),
        BRIGHTNESS_RANGE,
    );
    let bright = reach.score(&icon.bright, &points(&signature.bright), BRIGHTNESS_RANGE);
    let dark = reach.score(&icon.dark, &points(&signature.dark), BRIGHTNESS_RANGE);
    bright
        .saturating_add(dark)
        .saturating_add(edge.saturating_mul(2))
        .saturating_add(no_edge)
        / SCORE_DIVISOR
}

fn colour_confidence(
    icon: &MeasuredIcon,
    signature: &IconMetrics,
    signature_spread: IconSpread,
    reach: PointReach,
) -> u32 {
    let edge = reach.score(&icon.edge, &points(&signature.edge), BRIGHTNESS_RANGE);
    let no_edge = reach.score(&icon.no_edge, &points(&signature.no_edge), BRIGHTNESS_RANGE);
    let (colour, gray) = if icon.spread.coloured_share != 0 && signature_spread.coloured_share != 0
    {
        (
            reach.score(&icon.colour, &points(&signature.colour), COLOUR_RANGE),
            reach.score(&icon.gray, &points(&signature.gray), COLOUR_RANGE),
        )
    } else {
        (0, 0)
    };
    let bright = reach.score(&icon.bright, &points(&signature.bright), BRIGHTNESS_RANGE);
    let dark = reach.score(&icon.dark, &points(&signature.dark), BRIGHTNESS_RANGE);
    let spread = spread_score(icon.spread, signature_spread);
    let weighted_middle = gray
        .saturating_add(bright)
        .saturating_add(no_edge)
        .saturating_mul(2)
        / 3;
    colour
        .saturating_add(weighted_middle)
        .saturating_add(dark)
        .saturating_add(edge)
        .saturating_add(spread)
        / SCORE_DIVISOR
}

fn spread_score(icon: IconSpread, signature: IconSpread) -> u32 {
    let pairs = [
        (icon.red, signature.red),
        (icon.green, signature.green),
        (icon.blue, signature.blue),
        (icon.coloured_share, signature.coloured_share),
    ];
    let total = pairs.iter().fold(0u32, |total, (measured, listed)| {
        let penalty = measured.abs_diff(*listed).saturating_mul(SPREAD_PENALTY);
        total.saturating_add(FULL_SCORE.saturating_sub(penalty))
    });
    total / SPREAD_VALUES
}

fn points(listed: &[IconPoint; ICON_METRIC_POINTS]) -> [MeasuredPoint; ICON_METRIC_POINTS] {
    listed.map(|point| MeasuredPoint {
        average: u32::from(point.average),
        x: u32::from(point.x),
        y: u32::from(point.y),
    })
}

fn joined(
    first: &[MeasuredPoint; ICON_METRIC_POINTS],
    second: &[MeasuredPoint; ICON_METRIC_POINTS],
) -> Vec<MeasuredPoint> {
    first.iter().chain(second).copied().collect()
}

#[derive(Clone, Copy)]
struct PointReach {
    farthest: u32,
}

impl PointReach {
    const fn of(side: u32) -> Self {
        Self {
            farthest: (side / 4).saturating_mul(3) / 4,
        }
    }

    fn score(self, measured: &[MeasuredPoint], listed: &[MeasuredPoint], range: u32) -> u32 {
        let tolerance = range / AVERAGE_TOLERANCE_DIVISOR;
        let total = measured.iter().fold(0u32, |total, point| {
            let best = listed
                .iter()
                .filter(|other| point.average.abs_diff(other.average) <= tolerance)
                .filter_map(|other| {
                    let distance = point_distance(point, other);
                    (distance <= self.farthest).then(|| {
                        FULL_SCORE.saturating_sub(
                            distance
                                .saturating_mul(DISTANCE_PENALTY)
                                .checked_div(self.farthest)
                                .unwrap_or(0),
                        )
                    })
                })
                .max()
                .unwrap_or(0);
            total.saturating_add(best)
        });
        u32::try_from(measured.len())
            .ok()
            .and_then(|count| total.checked_div(count))
            .unwrap_or(0)
    }
}

fn point_distance(first: &MeasuredPoint, second: &MeasuredPoint) -> u32 {
    let across = u64::from(first.x.abs_diff(second.x));
    let down = u64::from(first.y.abs_diff(second.y));
    let squared = across
        .saturating_mul(across)
        .saturating_add(down.saturating_mul(down));
    u32::try_from(squared.isqrt()).unwrap_or(u32::MAX)
}
