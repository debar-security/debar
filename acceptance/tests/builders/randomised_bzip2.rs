use std::ops::Range;

use acceptance::bzip2_files::bzip2_file;

const RANDOMISED_BIT: usize = 112;
const BLOCK_CHECK: Range<usize> = 10..14;
const FIRST_BYTE_A_RANDOMISED_BLOCK_FLIPS: usize = 617;

#[must_use]
pub fn randomised_bzip2_file(contents: &[u8]) -> Vec<u8> {
    let mut flipped = contents.to_vec();
    flipped[FIRST_BYTE_A_RANDOMISED_BLOCK_FLIPS] ^= 1;
    let mut file = bzip2_file(&flipped);
    let check: Vec<u8> = bzip2_file(contents)[BLOCK_CHECK].to_vec();
    let check_bits = bits_of(&check);
    file[BLOCK_CHECK].copy_from_slice(&check);
    let mut bits = bits_of(&file);
    bits[RANDOMISED_BIT] = true;
    let end_magic = bits_of(&[0x17, 0x72, 0x45, 0x38, 0x50, 0x90]);
    let end = bits
        .windows(end_magic.len())
        .rposition(|window| window == end_magic)
        .unwrap();
    let stream_check = end + end_magic.len();
    bits[stream_check..stream_check + check_bits.len()].copy_from_slice(&check_bits);
    bits.chunks(8)
        .map(|byte| byte.iter().fold(0, |held, bit| held << 1 | u8::from(*bit)))
        .collect()
}

fn bits_of(bytes: &[u8]) -> Vec<bool> {
    bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| byte >> shift & 1 == 1))
        .collect()
}
