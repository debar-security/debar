#![forbid(unsafe_code)]

mod bmp_pictures;
mod caught_panics;
mod cosine_transform;
mod fingerprint_bits;
mod float_conversions;
mod gif_pictures;
mod jpeg_clear_stretch;
mod jpeg_entropy;
mod jpeg_frames;
mod jpeg_huffman_tables;
mod jpeg_inverse_transform;
mod jpeg_pictures;
mod jpeg_segments;
mod kernel_sine;
mod luma_as_grey;
mod lzw_table_restarts;
mod pixel_colours;
mod png_pictures;
mod shrinking;
mod tiff_pictures;

use crate::caught_panics::caught;
use std::hint::black_box;
use std::io::{BufRead, Seek};
use std::sync::{Mutex, PoisonError};

static ONE_UNBOUNDED_PICTURE_AT_A_TIME: Mutex<()> = Mutex::new(());

const REFERENCE_PICTURE_BOUND: u64 = 512 * 1024 * 1024;
const SMALLEST_OBJECT_FINGERPRINTED: u64 = 6;
const PNG_MARK: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const GIF_MARKS: [[u8; 6]; 2] = [*b"GIF87a", *b"GIF89a"];
const JPEG_MARK: [u8; 3] = [0xff, 0xd8, 0xff];
const TIFF_MARKS: [[u8; 4]; 2] = [*b"II*\0", *b"MM\0*"];
const BMP_MARK: [u8; 2] = *b"BM";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PictureFormat {
    Png,
    Gif,
    Jpeg,
    Tiff,
    Bmp,
}

impl PictureFormat {
    #[must_use]
    pub fn recognised(object_length: u64, first_bytes: &[u8]) -> Option<Self> {
        if object_length < SMALLEST_OBJECT_FINGERPRINTED {
            return None;
        }
        if first_bytes.starts_with(&PNG_MARK) {
            Some(Self::Png)
        } else if GIF_MARKS.iter().any(|mark| first_bytes.starts_with(mark)) {
            Some(Self::Gif)
        } else if first_bytes.starts_with(&JPEG_MARK) {
            Some(Self::Jpeg)
        } else if TIFF_MARKS.iter().any(|mark| first_bytes.starts_with(mark)) {
            Some(Self::Tiff)
        } else if first_bytes.starts_with(&BMP_MARK) {
            Some(Self::Bmp)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PictureWork {
    pub decoded_pixels: u64,
    pub picture_pixels: u64,
    pub rows: u64,
    pub shrinking_terms: u64,
    pub kernel_evaluations: u64,
    pub inflated_bytes: u64,
    pub blocks_scanned: u64,
    pub segments_read: u64,
    pub huffman_tables_derived: u64,
    pub reads_handed: u64,
    pub bytes_handed: u64,
    pub chunks_read: u64,
    pub decoders_started: u64,
    pub directory_entries: u64,
    pub clear_codes: u64,
}

impl PictureWork {
    pub const NONE: Self = Self {
        decoded_pixels: 0,
        picture_pixels: 0,
        rows: 0,
        shrinking_terms: 0,
        kernel_evaluations: 0,
        inflated_bytes: 0,
        blocks_scanned: 0,
        segments_read: 0,
        huffman_tables_derived: 0,
        reads_handed: 0,
        bytes_handed: 0,
        chunks_read: 0,
        decoders_started: 0,
        directory_entries: 0,
        clear_codes: 0,
    };
}

struct TermShares {
    per_row: u64,
    left: u64,
}

impl TermShares {
    fn over_rows(terms: u64, rows: u32) -> Self {
        Self {
            per_row: terms.checked_div(u64::from(rows)).unwrap_or(0),
            left: terms,
        }
    }

    fn next_row(&mut self) -> u64 {
        let share = self.per_row.min(self.left);
        self.left = self.left.saturating_sub(share);
        share
    }

    fn rest(&mut self) -> u64 {
        std::mem::take(&mut self.left)
    }
}

fn paid<E>(
    pay: &mut impl FnMut(PictureWork) -> Result<(), E>,
    work: PictureWork,
) -> Result<(), NoFingerprint<E>> {
    pay(work).map_err(NoFingerprint::Unpaid)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    BeyondTheReferenceBound,
    VariantNotRead,
    MemoryLimit,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NoFingerprint<E> {
    Damaged,
    DecoderPanicked,
    Refused(Refusal),
    Unpaid(E),
}

pub fn picture_fingerprint<R: BufRead + Seek, E>(
    format: PictureFormat,
    reader: R,
    object_length: u64,
    memory: Option<u64>,
    pay: impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let _alone = memory.is_none().then(|| {
        ONE_UNBOUNDED_PICTURE_AT_A_TIME
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    });
    match format {
        PictureFormat::Png => caught(|| png_pictures::png_fingerprint(reader, memory, pay))
            .unwrap_or(Err(NoFingerprint::DecoderPanicked)),
        PictureFormat::Gif => {
            caught(|| gif_pictures::gif_fingerprint(reader, object_length, memory, pay))
                .unwrap_or(Err(NoFingerprint::DecoderPanicked))
        }
        PictureFormat::Jpeg => jpeg_pictures::jpeg_fingerprint(reader, object_length, memory, pay),
        PictureFormat::Bmp => bmp_pictures::bmp_fingerprint(reader, object_length, memory, pay),
        PictureFormat::Tiff => tiff_pictures::tiff_fingerprint(reader, object_length, memory, pay),
    }
}

fn allowance_after<E>(memory: Option<u64>, need: u64) -> Result<u64, NoFingerprint<E>> {
    match memory {
        None => granted_by_the_system(need).then_some(u64::MAX),
        Some(memory) => memory.checked_sub(need).filter(|left| *left > 0),
    }
    .ok_or(NoFingerprint::Refused(Refusal::MemoryLimit))
}

fn held_beyond_what_a_size_counts(memory: Option<u64>, bytes: u64) -> u64 {
    if memory.is_none() { bytes } else { 0 }
}

fn granted_by_the_system(bytes: u64) -> bool {
    let mut asked_for = Vec::<u8>::new();
    let granted = asked_for
        .try_reserve_exact(usize::try_from(bytes).unwrap_or(usize::MAX))
        .is_ok();
    black_box(&asked_for);
    granted
}

#[cfg(test)]
mod test_pictures {
    use sha2::{Digest, Sha256};

    use crate::fingerprint_bits::fingerprint_of;
    use crate::pixel_colours::{PixelLayout, grey_row};
    use crate::shrinking::{PictureSize, ShrinkingPlan};

    fn test_pattern(width: u32, height: u32) -> Vec<u8> {
        let mut pixels = Vec::new();
        for y in 0..height {
            for x in 0..width {
                let red = 127.5 + 127.5 * (f64::from(x) / f64::from(width.max(1)) * 6.0).sin();
                let green = 127.5 + 127.5 * (f64::from(y) / f64::from(height.max(1)) * 5.0).cos();
                let blue = x.wrapping_mul(7).wrapping_add(y.wrapping_mul(13)) % 256;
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
        let pixels = test_pattern(width, height);
        let digest = Sha256::digest(&pixels)
            .iter()
            .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
        assert_eq!(digest, pattern_sha256);
        let size = PictureSize { width, height };
        let plan = ShrinkingPlan::new(size, rows_arrive_in_order);
        let row_bytes = usize::try_from(width).unwrap_or(0).wrapping_mul(3);
        let mut grey = vec![0; usize::try_from(width).unwrap_or(0)];
        if !rows_arrive_in_order {
            let mut plane = Vec::new();
            for row in pixels.chunks_exact(row_bytes) {
                grey_row(PixelLayout::Rgb8, row, &mut grey);
                plane.extend_from_slice(&grey);
            }
            return fingerprint_of(&plan.shrink_held_picture(plane));
        }
        let mut shrinking = plan.start();
        for row in pixels.chunks_exact(row_bytes) {
            grey_row(PixelLayout::Rgb8, row, &mut grey);
            shrinking.take_row(&grey);
        }
        fingerprint_of(&shrinking.finish())
    }

    #[test]
    fn the_test_pattern_has_the_expected_fingerprint() {
        let cases = [
            (
                96,
                64,
                "5562bc796b835af2e63346f78ecad5dda958f72de5b50859174fa07d218c5512",
                0xc2f9_d379_8329_8356_u64,
            ),
            (
                1000,
                700,
                "27e3dee6afb9ffad20b446a09063bc657810a9522b3f700783ea3aec65fdcd73",
                0xc0ff_ea75_c400_d54d,
            ),
            (
                32,
                32,
                "275d27a8ab7d7d2aa7d2be82f3f0abfab629de9bbcf057d64a466bebd866e247",
                0xc0b5_8537_ea62_ad5a,
            ),
            (
                7,
                5,
                "cb3609e57e2786306c26304aa6ecb6d36b6d3777c3f445ffec02809b68427bca",
                0xc39f_bc41_9644_69ec,
            ),
            (
                1,
                1,
                "60864036ddf3136dc59ea0b425a9dea1d73ce6bca56a9d14e286a56b7f2b190c",
                0x8000_0000_0000_0000,
            ),
            (
                1,
                200,
                "54cd7798fb4753839ab1abd6a29230e7e68b491bcf5f85186c90d182c59e2f85",
                0x8080_8000_8000_8000,
            ),
            (
                200,
                1,
                "690c9a98fcbe29e03ea8989dac4a10c17262a51bc680c6b5db10ec14abb4d30d",
                0xc000_0000_0000_0000,
            ),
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
