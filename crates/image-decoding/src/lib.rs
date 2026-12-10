#![forbid(unsafe_code)]

mod cosine_transform;
mod fingerprint_bits;
mod float_conversions;
mod kernel_sine;
mod pixel_colours;
mod shrinking;

#[cfg(test)]
mod study_pictures {
    use sha2::{Digest, Sha256};

    use crate::fingerprint_bits::fingerprint_of;
    use crate::pixel_colours::{PixelLayout, grey_row};
    use crate::shrinking::{PictureSize, ShrinkingPlan};

    fn study_pattern(width: u32, height: u32) -> Vec<u8> {
        let mut pixels = Vec::new();
        for y in 0..height {
            for x in 0..width {
                let red = 127.5 + 127.5 * (f64::from(x) / f64::from(width.max(1)) * 6.0).sin();
                let green = 127.5 + 127.5 * (f64::from(y) / f64::from(height.max(1)) * 5.0).cos();
                let blue = (x * 7 + y * 13) % 256;
                pixels.extend([
                    whole_byte(red),
                    whole_byte(green),
                    u8::try_from(blue).unwrap_or(0),
                ]);
            }
        }
        pixels
    }

    fn whole_byte(level: f64) -> u8 {
        (0..=u8::MAX)
            .rev()
            .find(|candidate| f64::from(*candidate) <= level)
            .unwrap_or(0)
    }

    fn fingerprint_of_pattern(
        width: u32,
        height: u32,
        pattern_sha256: &str,
        rows_arrive_in_order: bool,
    ) -> u64 {
        let pixels = study_pattern(width, height);
        let digest: String = Sha256::digest(&pixels)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(digest, pattern_sha256);
        let size = PictureSize { width, height };
        let mut shrinking = ShrinkingPlan::new(size, rows_arrive_in_order).start();
        let row_bytes = usize::try_from(width).unwrap_or(0) * 3;
        let mut grey = vec![0; usize::try_from(width).unwrap_or(0)];
        for row in pixels.chunks_exact(row_bytes) {
            grey_row(PixelLayout::Rgb8, row, &mut grey);
            shrinking.take_row(&grey);
        }
        fingerprint_of(&shrinking.finish())
    }

    #[test]
    fn the_study_pattern_fingerprints_as_the_reference_does() {
        let cases = [
            (96, 64, "5562bc796b835af2e63346f78ecad5dda958f72de5b50859174fa07d218c5512", 0xc2f9_d379_8329_8356_u64),
            (1000, 700, "27e3dee6afb9ffad20b446a09063bc657810a9522b3f700783ea3aec65fdcd73", 0xc0ff_ea75_c400_d54d),
            (32, 32, "275d27a8ab7d7d2aa7d2be82f3f0abfab629de9bbcf057d64a466bebd866e247", 0xc0b5_8537_ea62_ad5a),
            (7, 5, "cb3609e57e2786306c26304aa6ecb6d36b6d3777c3f445ffec02809b68427bca", 0xc39f_bc41_9644_69ec),
            (1, 1, "60864036ddf3136dc59ea0b425a9dea1d73ce6bca56a9d14e286a56b7f2b190c", 0x8000_0000_0000_0000),
            (1, 200, "54cd7798fb4753839ab1abd6a29230e7e68b491bcf5f85186c90d182c59e2f85", 0x8080_8000_8000_8000),
            (200, 1, "690c9a98fcbe29e03ea8989dac4a10c17262a51bc680c6b5db10ec14abb4d30d", 0xc000_0000_0000_0000),
        ];
        for (width, height, pattern_sha256, expected) in cases {
            for rows_arrive_in_order in [true, false] {
                assert_eq!(
                    format!(
                        "{:016x}",
                        fingerprint_of_pattern(width, height, pattern_sha256, rows_arrive_in_order)
                    ),
                    format!("{expected:016x}"),
                    "{width} x {height}, rows in order: {rows_arrive_in_order}"
                );
            }
        }
    }
}
