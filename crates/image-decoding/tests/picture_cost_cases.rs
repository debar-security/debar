#![forbid(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

use std::io::Cursor;

use debar_image_decoding::{PictureFormat, PictureWork, PlanesInMemory, picture_fingerprint};

fn encoded_png(width: u32, height: u32, colour: png::ColorType, depth: png::BitDepth) -> Vec<u8> {
    let samples = match colour {
        png::ColorType::Grayscale | png::ColorType::Indexed => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
    };
    let bytes_per_sample = if depth == png::BitDepth::Sixteen {
        2
    } else {
        1
    };
    let length = width as usize * height as usize * samples * bytes_per_sample;
    let pixels: Vec<u8> = (0..length)
        .map(|index| ((index * 2_654_435_761) >> 13) as u8)
        .collect();
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(colour);
    encoder.set_depth(depth);
    encoder.set_filter(png::Filter::Paeth);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&pixels).unwrap();
    writer.finish().unwrap();
    out
}

fn encoded_gif(screen: (u16, u16), frame: (u16, u16), interlaced: bool) -> Vec<u8> {
    let palette: Vec<u8> = (0..=255_u8)
        .flat_map(|i| [i, i.wrapping_mul(3), i.wrapping_mul(7)])
        .collect();
    let mut out = Vec::new();
    {
        let mut encoder = gif::Encoder::new(&mut out, screen.0, screen.1, &palette).unwrap();
        let length = usize::from(frame.0) * usize::from(frame.1);
        let indices: Vec<u8> = (0..length)
            .map(|index| ((index * 2_654_435_761) >> 13) as u8)
            .collect();
        let mut picture = gif::Frame::from_indexed_pixels(frame.0, frame.1, indices, None);
        picture.interlaced = interlaced;
        encoder.write_frame(&picture).unwrap();
    }
    out
}

fn fingerprint_once(format: PictureFormat, bytes: &[u8]) -> PictureWork {
    let mut charged = PictureWork::NONE;
    let _ = picture_fingerprint(
        format,
        Cursor::new(bytes),
        bytes.len() as u64,
        None,
        |work| -> Result<(), ()> {
            charged.decoded_pixels += work.decoded_pixels;
            charged.picture_pixels += work.picture_pixels;
            charged.rows += work.rows;
            charged.shrinking_terms += work.shrinking_terms;
            charged.kernel_evaluations += work.kernel_evaluations;
            charged.inflated_bytes += work.inflated_bytes;
            charged.blocks_scanned += work.blocks_scanned;
            Ok(())
        },
        &mut PlanesInMemory::default(),
    );
    charged
}

#[test]
#[ignore = "a cost case, run under callgrind to measure the charge's constants"]
fn cost_of_a_wide_tall_rgba16_png() {
    let bytes = encoded_png(1024, 1024, png::ColorType::Rgba, png::BitDepth::Sixteen);
    println!("{:?}", fingerprint_once(PictureFormat::Png, &bytes));
}

#[test]
#[ignore = "a cost case, run under callgrind to measure the charge's constants"]
fn cost_of_a_wide_tall_grey8_png() {
    let bytes = encoded_png(1024, 1024, png::ColorType::Grayscale, png::BitDepth::Eight);
    println!("{:?}", fingerprint_once(PictureFormat::Png, &bytes));
}

#[test]
#[ignore = "a cost case, run under callgrind to measure the charge's constants"]
fn cost_of_a_single_row_png() {
    let bytes = encoded_png(65_535, 1, png::ColorType::Grayscale, png::BitDepth::Eight);
    println!("{:?}", fingerprint_once(PictureFormat::Png, &bytes));
}

#[test]
#[ignore = "a cost case, run under callgrind to measure the charge's constants"]
fn cost_of_a_single_column_png() {
    let bytes = encoded_png(1, 65_535, png::ColorType::Grayscale, png::BitDepth::Eight);
    println!("{:?}", fingerprint_once(PictureFormat::Png, &bytes));
}

#[test]
#[ignore = "a cost case, run under callgrind to measure the charge's constants"]
fn cost_of_a_whole_screen_gif() {
    let bytes = encoded_gif((1024, 1024), (1024, 1024), false);
    println!("{:?}", fingerprint_once(PictureFormat::Gif, &bytes));
}

#[test]
#[ignore = "a cost case, run under callgrind to measure the charge's constants"]
fn cost_of_an_interlaced_gif() {
    let bytes = encoded_gif((1024, 1024), (1024, 1024), true);
    println!("{:?}", fingerprint_once(PictureFormat::Gif, &bytes));
}

#[test]
#[ignore = "a cost case, run under callgrind to measure the charge's constants"]
fn cost_of_a_tiny_frame_on_a_large_screen_gif() {
    let bytes = encoded_gif((4096, 4096), (1, 1), false);
    println!("{:?}", fingerprint_once(PictureFormat::Gif, &bytes));
}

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

fn with_profile_chunk(png: &[u8], profile: &[u8]) -> Vec<u8> {
    let mut data = b"profile\x00\x00".to_vec();
    data.extend(fdeflate::compress_to_vec(profile));
    let mut body = b"iCCP".to_vec();
    body.extend_from_slice(&data);
    let mut chunk = (data.len() as u32).to_be_bytes().to_vec();
    chunk.extend_from_slice(&body);
    chunk.extend_from_slice(&crc32(&body).to_be_bytes());
    let after_header = 8 + 25;
    [&png[..after_header], &chunk, &png[after_header..]].concat()
}

#[test]
#[ignore = "a cost case, run under callgrind to measure the charge's constants"]
fn cost_of_a_png_with_a_large_profile() {
    let small = encoded_png(4, 4, png::ColorType::Grayscale, png::BitDepth::Eight);
    let bytes = with_profile_chunk(&small, &vec![0_u8; 64 << 20]);
    println!(
        "{} bytes, {:?}",
        bytes.len(),
        fingerprint_once(PictureFormat::Png, &bytes)
    );
}
