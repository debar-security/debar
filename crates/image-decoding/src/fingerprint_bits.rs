use crate::cosine_transform::{SIDE, doubled_cosine_transform};

pub(crate) type ShrunkenPicture = [[u8; SIDE]; SIDE];

const LOW_FREQUENCIES: usize = 8;

pub(crate) fn fingerprint_of(shrunken: &ShrunkenPicture) -> u64 {
    let brightnesses = shrunken.map(|row| row.map(brightness));
    let columns_transformed = transposed(&brightnesses).map(doubled_cosine_transform);
    let transformed = transposed(&columns_transformed).map(doubled_cosine_transform);
    let mut low = [0.0_f32; 64];
    for (slot, value) in low.iter_mut().zip(
        transformed
            .iter()
            .take(LOW_FREQUENCIES)
            .flat_map(|row| row.iter().take(LOW_FREQUENCIES)),
    ) {
        *slot = *value;
    }
    bits_above_the_median(&low)
}

fn transposed(matrix: &[[f32; SIDE]; SIDE]) -> [[f32; SIDE]; SIDE] {
    let mut flipped = *matrix;
    for (row_index, row) in matrix.iter().enumerate() {
        for (flipped_row, value) in flipped.iter_mut().zip(row) {
            if let Some(slot) = flipped_row.get_mut(row_index) {
                *slot = *value;
            }
        }
    }
    flipped
}

fn brightness(grey: u8) -> f32 {
    (f32::from(grey) / 255.0).clamp(0.0, 1.0)
}

#[expect(clippy::manual_midpoint)]
fn bits_above_the_median(low: &[f32; 64]) -> u64 {
    let mut sorted = *low;
    sorted.sort_by(f32::total_cmp);
    let median = (sorted[31] + sorted[32]) / 2.0;
    low.iter().fold(0_u64, |bits, value| {
        (bits << 1) | u64::from(*value > median)
    })
}

#[cfg(test)]
mod tests {
    use super::{ShrunkenPicture, fingerprint_of};

    #[test]
    fn an_all_zero_picture_has_no_bit_set() {
        assert_eq!(fingerprint_of(&[[0; 32]; 32]), 0);
    }

    #[test]
    fn a_constant_picture_sets_only_the_first_bit() {
        assert_eq!(fingerprint_of(&[[128; 32]; 32]), 0x8000_0000_0000_0000);
    }

    #[test]
    fn a_picture_varying_along_its_width_sets_bits_of_the_first_byte_only() {
        let picture: ShrunkenPicture = std::array::from_fn(|_| {
            std::array::from_fn(|column| u8::try_from(column * 8).unwrap_or(0))
        });
        assert_eq!(fingerprint_of(&picture) & 0x00ff_ffff_ffff_ffff, 0);
    }
}
