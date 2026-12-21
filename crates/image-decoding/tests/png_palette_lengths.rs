#![forbid(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

use std::io::Cursor;

use debar_image_decoding::{NoFingerprint, PictureFormat, PlanesInMemory, picture_fingerprint};

const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const INDEXED_COLOUR: u8 = 3;
const SIDE: u32 = 4;

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let (mut low, mut high) = (1_u32, 0_u32);
    for byte in bytes {
        low = (low + u32::from(*byte)) % 65_521;
        high = (high + low) % 65_521;
    }
    (high << 16) | low
}

fn chunk(kind: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut typed = kind.to_vec();
    typed.extend_from_slice(body);
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&typed);
    out.extend_from_slice(&crc32(&typed).to_be_bytes());
    out
}

fn stored_zlib(raw: &[u8]) -> Vec<u8> {
    let length = raw.len() as u16;
    let mut out = vec![0x78, 0x01, 0x01];
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&(!length).to_le_bytes());
    out.extend_from_slice(raw);
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

fn header(bit_depth: u8) -> Vec<u8> {
    let mut body = SIDE.to_be_bytes().to_vec();
    body.extend_from_slice(&SIDE.to_be_bytes());
    body.extend_from_slice(&[bit_depth, INDEXED_COLOUR, 0, 0, 0]);
    chunk(*b"IHDR", &body)
}

fn picture_data(bit_depth: u8) -> Vec<u8> {
    let row_bytes = (SIDE * u32::from(bit_depth)).div_ceil(8) as usize;
    let rows: Vec<u8> = (0..SIDE)
        .flat_map(|_| std::iter::once(0).chain(std::iter::repeat_n(0, row_bytes)))
        .collect();
    chunk(*b"IDAT", &stored_zlib(&rows))
}

struct PalettePicture {
    bit_depth: u8,
    palette: Vec<u8>,
    transparency: Option<Vec<u8>>,
    palette_after_data: bool,
}

impl PalettePicture {
    fn with_palette_bytes(length: usize) -> Self {
        Self {
            bit_depth: 8,
            palette: (0..length).map(|index| index as u8).collect(),
            transparency: None,
            palette_after_data: false,
        }
    }

    fn encoded(&self) -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        out.extend_from_slice(&header(self.bit_depth));
        if !self.palette_after_data {
            out.extend_from_slice(&chunk(*b"PLTE", &self.palette));
        }
        if let Some(alpha) = &self.transparency {
            out.extend_from_slice(&chunk(*b"tRNS", alpha));
        }
        out.extend_from_slice(&picture_data(self.bit_depth));
        if self.palette_after_data {
            out.extend_from_slice(&chunk(*b"PLTE", &self.palette));
        }
        out.extend_from_slice(&chunk(*b"IEND", &[]));
        out
    }
}

fn fingerprint_of(bytes: &[u8]) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        PictureFormat::Png,
        Cursor::new(bytes),
        bytes.len() as u64,
        None,
        |_| Ok(()),
        &mut PlanesInMemory::default(),
    )
}

#[test]
fn a_palette_of_at_most_256_whole_entries_is_fingerprinted() {
    for length in [0, 3, 6, 768] {
        let picture = PalettePicture::with_palette_bytes(length);
        assert!(
            fingerprint_of(&picture.encoded()).is_ok(),
            "a palette of {length} bytes"
        );
    }
}

#[test]
fn a_palette_ending_in_a_partial_entry_is_damage_not_a_decoder_panic() {
    for length in [1, 2, 4, 5, 7, 8, 766, 767, 769, 770] {
        let picture = PalettePicture::with_palette_bytes(length);
        assert_eq!(
            fingerprint_of(&picture.encoded()),
            Err(NoFingerprint::Damaged),
            "a palette of {length} bytes"
        );
    }
}

#[test]
fn a_palette_of_more_than_256_entries_is_damage_not_a_decoder_panic() {
    for length in [771, 774, 3 * 1024] {
        let picture = PalettePicture::with_palette_bytes(length);
        assert_eq!(
            fingerprint_of(&picture.encoded()),
            Err(NoFingerprint::Damaged),
            "a palette of {length} bytes"
        );
    }
}

#[test]
fn a_partial_palette_entry_is_damage_with_transparency_and_at_every_depth() {
    for bit_depth in [1, 2, 4, 8] {
        for transparency in [None, Some(vec![0x80])] {
            let picture = PalettePicture {
                bit_depth,
                palette: vec![1, 2, 3, 4],
                transparency: transparency.clone(),
                palette_after_data: false,
            };
            assert_eq!(
                fingerprint_of(&picture.encoded()),
                Err(NoFingerprint::Damaged),
                "depth {bit_depth}, transparency {transparency:?}"
            );
        }
    }
}

#[test]
fn a_partial_palette_entry_after_the_picture_data_is_damage_not_a_decoder_panic() {
    let picture = PalettePicture {
        palette_after_data: true,
        ..PalettePicture::with_palette_bytes(4)
    };
    assert_eq!(
        fingerprint_of(&picture.encoded()),
        Err(NoFingerprint::Damaged)
    );
}
