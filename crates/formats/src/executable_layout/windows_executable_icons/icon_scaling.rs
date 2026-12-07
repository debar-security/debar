use crate::executable_layout::windows_executable_icons::exact_power::whole_part;
use crate::executable_layout::windows_executable_icons::icon_bitmap::DecodedIcon;

const MEASURED_SIDES: [usize; 3] = [16, 24, 32];
const LARGEST_MEASURED_SIDE: usize = 32;
const HALVED_SIDE_FACTORS: [usize; 2] = [32, 24];
const PER_BYTE_HALF: u32 = 0xFEFE_FEFE;
const ROUND_TO_NEAREST: f64 = 0.5;

pub struct ScaledIcon {
    pub side: usize,
    pub pixels: Vec<u32>,
}

pub fn scaled(icon: DecodedIcon) -> ScaledIcon {
    let DecodedIcon {
        width,
        height,
        pixels,
    } = icon;
    if width == height && MEASURED_SIDES.contains(&width) {
        return ScaledIcon {
            side: width,
            pixels,
        };
    }
    if width == height
        && HALVED_SIDE_FACTORS
            .iter()
            .any(|factor| width.checked_rem(*factor) == Some(0))
    {
        return halved_until_measurable(width, pixels);
    }
    nearest_neighbour(width, height, &pixels)
}

fn halved_until_measurable(mut side: usize, mut pixels: Vec<u32>) -> ScaledIcon {
    while side > LARGEST_MEASURED_SIDE {
        let half = side / 2;
        let at = |x: usize, y: usize| {
            y.checked_mul(side)
                .and_then(|row| row.checked_add(x))
                .and_then(|index| pixels.get(index))
                .copied()
                .unwrap_or(0)
        };
        let mut halved = Vec::with_capacity(half.saturating_mul(half));
        for y in (0..half).map(|row| row.saturating_mul(2)) {
            for x in (0..half).map(|column| column.saturating_mul(2)) {
                let above = byte_average(at(x, y), at(x.saturating_add(1), y));
                let below = byte_average(
                    at(x, y.saturating_add(1)),
                    at(x.saturating_add(1), y.saturating_add(1)),
                );
                halved.push(byte_average(above, below));
            }
        }
        pixels = halved;
        side = half;
    }
    ScaledIcon { side, pixels }
}

fn byte_average(first: u32, second: u32) -> u32 {
    (((first ^ second) & PER_BYTE_HALF) >> 1).wrapping_add(first & second)
}

fn nearest_neighbour(width: usize, height: usize, pixels: &[u32]) -> ScaledIcon {
    let distance = |side: usize| width.abs_diff(side).saturating_add(height.abs_diff(side));
    let side = if distance(32) < distance(24) {
        32
    } else if distance(24) < distance(16) {
        24
    } else {
        16
    };
    let step_across = to_float(width) / to_float(side);
    let step_down = to_float(height) / to_float(side);
    let mut scaled = Vec::with_capacity(side.saturating_mul(side));
    for y in 0..side {
        let source_row = whole(to_float(y) * step_down);
        for x in 0..side {
            let source_column = whole(to_float(x) * step_across + ROUND_TO_NEAREST);
            let pixel = source_row
                .checked_mul(width)
                .and_then(|row| row.checked_add(source_column))
                .and_then(|index| pixels.get(index))
                .copied()
                .unwrap_or(0);
            scaled.push(pixel);
        }
    }
    ScaledIcon {
        side,
        pixels: scaled,
    }
}

fn to_float(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

fn whole(value: f64) -> usize {
    whole_part(value)
        .and_then(|whole| usize::try_from(whole).ok())
        .unwrap_or(0)
}
