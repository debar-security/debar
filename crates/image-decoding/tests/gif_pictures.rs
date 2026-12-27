#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::{self, BufRead, Cursor, Read, Seek, SeekFrom};

use debar_image_decoding::{NoFingerprint, PictureFormat, picture_fingerprint};

const PALETTE: [u8; 12] = [0, 0, 0, 200, 100, 50, 30, 220, 90, 255, 255, 255];

fn fingerprint(format: PictureFormat, bytes: &[u8]) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(format, Cursor::new(bytes), bytes.len() as u64, None, |_| {
        Ok(())
    })
}

fn gif_of(size: (u16, u16), indices: &[u8]) -> Vec<u8> {
    gif_in_order(size, indices, false)
}

fn gif_in_order(size: (u16, u16), indices: &[u8], interlaced: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = gif::Encoder::new(&mut out, size.0, size.1, &PALETTE).unwrap();
    let mut frame = gif::Frame::from_indexed_pixels(size.0, size.1, indices, None);
    frame.interlaced = interlaced;
    encoder.write_frame(&frame).unwrap();
    drop(encoder);
    out
}

fn png_of(size: (u16, u16), indices: &[u8]) -> Vec<u8> {
    let rgb: Vec<u8> = indices
        .iter()
        .flat_map(|index| {
            let start = usize::from(*index) * 3;
            PALETTE[start..start + 3].to_vec()
        })
        .collect();
    png_of_colours(size, &rgb)
}

fn png_of_colours(size: (u16, u16), rgb: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, u32::from(size.0), u32::from(size.1));
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(rgb).unwrap();
    drop(writer);
    out
}

#[test]
fn a_gif_whose_codes_run_over_the_ends_of_its_rows_gives_the_fingerprint_of_its_pixels() {
    let mut differences = Vec::new();
    for width in 1..=48_u16 {
        for height in 1..=48_u16 {
            for stripe in [usize::MAX, 97, 7] {
                let indices: Vec<u8> = (0..usize::from(width) * usize::from(height))
                    .map(|at| 1 + (at / stripe % 3) as u8)
                    .collect();
                let made = fingerprint(PictureFormat::Gif, &gif_of((width, height), &indices));
                let expected = fingerprint(PictureFormat::Png, &png_of((width, height), &indices));
                assert!(expected.is_ok());
                if made != expected {
                    differences.push((width, height, stripe, made));
                }
            }
        }
    }
    assert_eq!(differences, []);
}

#[test]
fn a_gif_frame_with_colours_of_its_own_is_drawn_in_them() {
    const SIZE: (u16, u16) = (40, 30);
    let other_colours: Vec<u8> = PALETTE.iter().rev().map(|value| value / 2 + 9).collect();
    let indices: Vec<u8> = (0..usize::from(SIZE.0) * usize::from(SIZE.1))
        .map(|at| (at / 211 % 4) as u8)
        .collect();
    let mut gif = Vec::new();
    let mut encoder = gif::Encoder::new(&mut gif, SIZE.0, SIZE.1, &other_colours).unwrap();
    let mut frame = gif::Frame::from_indexed_pixels(SIZE.0, SIZE.1, indices.clone(), None);
    frame.palette = Some(PALETTE.to_vec());
    encoder.write_frame(&frame).unwrap();
    drop(encoder);

    let in_the_frames_colours = fingerprint(PictureFormat::Png, &png_of(SIZE, &indices));
    let in_the_screens_colours = fingerprint(PictureFormat::Gif, &{
        let mut plain = Vec::new();
        let mut encoder = gif::Encoder::new(&mut plain, SIZE.0, SIZE.1, &other_colours).unwrap();
        encoder
            .write_frame(&gif::Frame::from_indexed_pixels(
                SIZE.0, SIZE.1, indices, None,
            ))
            .unwrap();
        drop(encoder);
        plain
    });
    assert_ne!(in_the_frames_colours, in_the_screens_colours);
    assert_eq!(fingerprint(PictureFormat::Gif, &gif), in_the_frames_colours);
}

fn pixels_read_as_one_picture(bytes: &[u8]) -> Option<((u16, u16), Vec<u8>)> {
    let mut options = gif::DecodeOptions::new();
    options.set_color_output(gif::ColorOutput::RGBA);
    let mut decoder = options.read_info(bytes).ok()?;
    let screen = (decoder.width(), decoder.height());
    let frame = decoder.next_frame_info().ok()??;
    assert_eq!((frame.width, frame.height), screen);
    let mut picture = vec![0; decoder.buffer_size()];
    decoder.read_into_buffer(&mut picture).ok()?;
    let rgb = picture
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|[red, green, blue, _]| [*red, *green, *blue])
        .collect();
    Some((screen, rgb))
}

struct GivingAFewBytesAtATime<'a>(Cursor<&'a Vec<u8>>);

impl Read for GivingAFewBytesAtATime<'_> {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        let few = room.len().min(1_000);
        self.0.read(&mut room[..few])
    }
}

impl BufRead for GivingAFewBytesAtATime<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.0.fill_buf()
    }

    fn consume(&mut self, count: usize) {
        self.0.consume(count);
    }
}

impl Seek for GivingAFewBytesAtATime<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.0.seek(to)
    }
}

struct Draws(u64);

impl Draws {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % bound
    }
}

#[test]
fn a_gif_damaged_or_interlaced_gives_what_reading_its_frame_as_one_picture_gives() {
    const PICTURE_DATA_STARTS_AT: usize = 13 + PALETTE.len() + 8 + 10;
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let mut fingerprinted = 0;
    let mut refused = 0;
    for case in 0..6_000 {
        let (widest, tallest) = [(90, 60), (90, 60), (90, 60), (400, 300)][draws.below(4)];
        let size = (
            1 + draws.below(widest) as u16,
            1 + draws.below(tallest) as u16,
        );
        let longest_run = [1, 3, 40, 4000][draws.below(4)];
        let mut indices = Vec::new();
        while indices.len() < usize::from(size.0) * usize::from(size.1) {
            let index = draws.below(4) as u8;
            indices.extend(vec![index; 1 + draws.below(longest_run)]);
        }
        indices.truncate(usize::from(size.0) * usize::from(size.1));
        let mut bytes = gif_in_order(size, &indices, draws.below(2) == 0);
        for _ in 0..draws.below(4) {
            let from = [PICTURE_DATA_STARTS_AT, bytes.len() * 7 / 8][draws.below(2)]
                .max(PICTURE_DATA_STARTS_AT);
            let at = from + draws.below(bytes.len() - from);
            bytes[at] = draws.below(256) as u8;
        }
        if draws.below(8) == 0 {
            bytes.truncate(PICTURE_DATA_STARTS_AT + draws.below(bytes.len()));
        }
        let expected = pixels_read_as_one_picture(&bytes)
            .map(|(size, rgb)| fingerprint(PictureFormat::Png, &png_of_colours(size, &rgb)));
        let made = picture_fingerprint(
            PictureFormat::Gif,
            GivingAFewBytesAtATime(Cursor::new(&bytes)),
            bytes.len() as u64,
            None,
            |_| Ok::<(), ()>(()),
        );
        if let Some(expected) = expected {
            assert!(expected.is_ok());
            assert_eq!(made, expected, "case {case}");
            fingerprinted += 1;
        } else {
            assert_eq!(made, Err(NoFingerprint::Damaged), "case {case}");
            refused += 1;
        }
    }
    assert!(
        fingerprinted > 1_000 && refused > 1_000,
        "{fingerprinted} {refused}"
    );
}
