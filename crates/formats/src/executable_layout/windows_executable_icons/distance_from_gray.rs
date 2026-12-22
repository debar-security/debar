use crate::executable_layout::windows_executable_icons::exact_power::power;

const GAMMA_THRESHOLD: u32 = 0x3D25_AEE6;
const GAMMA_OFFSET: u32 = 0x3D61_47AE;
const GAMMA_DIVISOR: u32 = 0x3F87_0A3D;
const GAMMA: u32 = 0x4019_999A;
const LINEAR_DIVISOR: u32 = 0x414E_B852;
const X_FROM_RED: u32 = 0x3ED3_2618;
const X_FROM_GREEN: u32 = 0x3EB7_1759;
const X_FROM_BLUE: u32 = 0x3E38_D4FE;
const Y_FROM_RED: u32 = 0x3E59_B3D0;
const Y_FROM_GREEN: u32 = 0x3F37_1759;
const Y_FROM_BLUE: u32 = 0x3D93_DD98;
const Z_FROM_RED: u32 = 0x3C9E_1B09;
const Z_FROM_GREEN: u32 = 0x3DF4_1F21;
const Z_FROM_BLUE: u32 = 0x3F73_53F8;
const WHITE_X: u32 = 0x42BE_1810;
const WHITE_Z: u32 = 0x42D9_C419;
const CUBE_THRESHOLD: u32 = 0x3C11_18C2;
const CUBE_SLOPE: u32 = 0x40F9_2F1B;
const GRAY_LIGHTNESS: u32 = 0x4254_C568;
const GRAY_A: u32 = 0x3B4D_EB98;
const GRAY_B: u32 = 0xBBCB_6905;
const CHANNEL_RANGE: f64 = 255.0;
const PERCENT: f64 = 100.0;
const WHITE_Y: f64 = 100.0;
const LIGHTNESS_SCALE: f64 = 116.0;
const LIGHTNESS_OFFSET: f64 = 16.0;
const A_SCALE: f64 = 500.0;
const B_SCALE: f64 = 200.0;

fn single(bits: u32) -> f64 {
    f64::from(f32::from_bits(bits))
}

fn one_third() -> f64 {
    f64::from(1.0_f32 / 3.0_f32)
}

fn cube_offset() -> f64 {
    f64::from(16.0_f32 / 116.0_f32)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rounding {
    EachOperation,
    FusedMultiplyAdd,
}

impl Rounding {
    pub fn product_plus(self, first: f64, second: f64, added: f64) -> f64 {
        match self {
            Self::EachOperation => first * second + added,
            Self::FusedMultiplyAdd => first.mul_add(second, added),
        }
    }

    fn weighted_sum(self, channels: [f64; 3], weights: [u32; 3]) -> f64 {
        let [red, green, blue] = channels;
        let [red_weight, green_weight, blue_weight] = weights.map(single);
        match self {
            Self::EachOperation => red * red_weight + green * green_weight + blue * blue_weight,
            Self::FusedMultiplyAdd => {
                blue.mul_add(blue_weight, red.mul_add(red_weight, green * green_weight))
            }
        }
    }
}

pub fn distance_from_gray(red: u8, green: u8, blue: u8, rounding: Rounding) -> f64 {
    let channels = [
        linear(red) * PERCENT,
        linear(green) * PERCENT,
        linear(blue) * PERCENT,
    ];
    let along_x = rounding.weighted_sum(channels, [X_FROM_RED, X_FROM_GREEN, X_FROM_BLUE]);
    let along_y = rounding.weighted_sum(channels, [Y_FROM_RED, Y_FROM_GREEN, Y_FROM_BLUE]);
    let along_z = rounding.weighted_sum(channels, [Z_FROM_RED, Z_FROM_GREEN, Z_FROM_BLUE]);
    let along_x = cube_scaled(along_x / single(WHITE_X), rounding);
    let along_y = cube_scaled(along_y / WHITE_Y, rounding);
    let along_z = cube_scaled(along_z / single(WHITE_Z), rounding);
    let lightness =
        single(GRAY_LIGHTNESS) - rounding.product_plus(LIGHTNESS_SCALE, along_y, -LIGHTNESS_OFFSET);
    let red_green = rounding.product_plus(-(along_x - along_y), A_SCALE, single(GRAY_A));
    let yellow_blue = rounding.product_plus(-(along_y - along_z), B_SCALE, single(GRAY_B));
    let squares = match rounding {
        Rounding::EachOperation => {
            lightness * lightness + red_green * red_green + yellow_blue * yellow_blue
        }
        Rounding::FusedMultiplyAdd => yellow_blue.mul_add(
            yellow_blue,
            lightness.mul_add(lightness, red_green * red_green),
        ),
    };
    squares.sqrt()
}

fn linear(channel: u8) -> f64 {
    let fraction = f64::from(channel) / CHANNEL_RANGE;
    if fraction > single(GAMMA_THRESHOLD) {
        power(
            (fraction + single(GAMMA_OFFSET)) / single(GAMMA_DIVISOR),
            single(GAMMA),
        )
    } else {
        fraction / single(LINEAR_DIVISOR)
    }
}

fn cube_scaled(value: f64, rounding: Rounding) -> f64 {
    if value > single(CUBE_THRESHOLD) {
        power(value, one_third())
    } else {
        rounding.product_plus(single(CUBE_SLOPE), value, cube_offset())
    }
}

#[cfg(test)]
mod tests {
    use super::{Rounding, distance_from_gray};

    const DISTANCES_EACH_ROUNDED_AND_FUSED: [(u32, u64, u64); 5] = [
        (0xFF_0000, 0x405A_24EF_8E01_8466, 0x405A_24EF_8E01_8466),
        (0xFF_FFFF, 0x4047_6753_2877_E998, 0x4047_6753_2877_E998),
        (0x00_0000, 0x404A_98AD_0451_2280, 0x404A_98AD_0451_2280),
        (0x4D_AA16, 0x4053_C973_122E_FCCB, 0x4053_C973_122E_FCCB),
        (0xBE_CD0E, 0x4055_4973_122E_FCCA, 0x4055_4973_122E_FCCB),
    ];

    #[test]
    fn each_rounding_gives_its_own_distance_bit_for_bit() {
        for (colour, each_rounded, fused) in DISTANCES_EACH_ROUNDED_AND_FUSED {
            let [_, red, green, blue] = colour.to_be_bytes();
            assert_eq!(
                distance_from_gray(red, green, blue, Rounding::EachOperation).to_bits(),
                each_rounded,
                "{colour:06X}"
            );
            assert_eq!(
                distance_from_gray(red, green, blue, Rounding::FusedMultiplyAdd).to_bits(),
                fused,
                "{colour:06X}"
            );
        }
    }
}
