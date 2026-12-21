#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use std::io::{Cursor, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};

use debar_image_decoding::{
    MOST_PLANE_BYTES_OF_A_PICTURE, NoFingerprint, PictureFormat, PicturePlanes, Plane,
    PlanesInMemory, Refusal, picture_fingerprint,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use zune_core::bytestream::ZCursor;
use zune_core::colorspace::ColorSpace;
use zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const GREY_COLOUR_TYPE: u8 = 0;
const RGB_COLOUR_TYPE: u8 = 2;
const MUTANTS_OF_EACH_PICTURE: usize = 16;

enum Held {
    Picture(Vec<u8>, u8, u32, u32),
    NoPicture,
    Panicked,
}

fn held_decode(bytes: &[u8]) -> Held {
    let options = DecoderOptions::default()
        .set_strict_mode(false)
        .set_max_width(usize::MAX)
        .set_max_height(usize::MAX);
    let decoded = catch_unwind(AssertUnwindSafe(|| {
        let mut headers = JpegDecoder::new_with_options(ZCursor::new(bytes), options);
        headers.decode_headers()?;
        let (width, height) = headers.dimensions().unwrap();
        let (output, colour_type) = match headers.input_colorspace().unwrap() {
            ColorSpace::Luma => (ColorSpace::Luma, GREY_COLOUR_TYPE),
            _ => (ColorSpace::RGB, RGB_COLOUR_TYPE),
        };
        let mut decoder = JpegDecoder::new_with_options(
            ZCursor::new(bytes),
            options.jpeg_set_out_colorspace(output),
        );
        let channels = if colour_type == GREY_COLOUR_TYPE {
            1
        } else {
            3
        };
        let mut pixels = vec![0_u8; width * height * channels];
        decoder.decode_into(&mut pixels)?;
        Ok::<_, zune_jpeg::errors::DecodeErrors>((pixels, colour_type, width as u32, height as u32))
    }));
    match decoded {
        Err(_) => Held::Panicked,
        Ok(Err(_)) => Held::NoPicture,
        Ok(Ok((pixels, colour_type, width, height))) => {
            Held::Picture(pixels, colour_type, width, height)
        }
    }
}

fn png_of(pixels: &[u8], colour_type: u8, width: u32, height: u32) -> Vec<u8> {
    let channels = if colour_type == GREY_COLOUR_TYPE {
        1
    } else {
        3
    };
    let mut rows = Vec::new();
    for row in pixels.chunks((width as usize * channels).max(1)) {
        rows.push(0);
        rows.extend_from_slice(row);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&rows).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, colour_type, 0, 0, 0]);
    let mut png = PNG_SIGNATURE.to_vec();
    for (kind, data) in [
        (*b"IHDR", header),
        (*b"IDAT", compressed),
        (*b"IEND", Vec::new()),
    ] {
        png.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut crc = flate2::Crc::new();
        crc.update(&kind);
        crc.update(&data);
        png.extend_from_slice(&kind);
        png.extend_from_slice(&data);
        png.extend_from_slice(&crc.sum().to_be_bytes());
    }
    png
}

fn fingerprint(
    format: PictureFormat,
    bytes: &[u8],
    memory: Option<u64>,
) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        format,
        Cursor::new(bytes),
        bytes.len() as u64,
        memory,
        |_| Ok(()),
        &mut PlanesInMemory::default(),
    )
}

enum Agreement {
    Agrees,
    TheHeldDecoderPanicked,
}

fn agreement(name: &str, bytes: &[u8]) -> Agreement {
    let debar = fingerprint(PictureFormat::Jpeg, bytes, None);
    match held_decode(bytes) {
        Held::Panicked => Agreement::TheHeldDecoderPanicked,
        Held::NoPicture => {
            assert!(
                debar.is_err(),
                "{name}: the held decoder gives no picture, Debar {debar:?}"
            );
            Agreement::Agrees
        }
        Held::Picture(pixels, colour_type, width, height) => {
            let held = fingerprint(
                PictureFormat::Png,
                &png_of(&pixels, colour_type, width, height),
                None,
            );
            assert_eq!(debar.ok(), held.ok(), "{name}");
            Agreement::Agrees
        }
    }
}

struct Mutations(u64);

impl Mutations {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    fn mutant_of(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut mutant = bytes.to_vec();
        let from = mutant.len() / 3;
        for _ in 0..=self.below(3) {
            let at = from + self.below(mutant.len() - from);
            match self.below(6) {
                0 => mutant[at] = self.next() as u8,
                1 => mutant[at] ^= 1 << self.below(8),
                2 => mutant.truncate(at),
                3 => {
                    let marker = [
                        0xd0, 0xd3, 0xd7, 0xd9, 0xda, 0xdb, 0xc4, 0xdd, 0xee, 0xfe, 0x01, 0xff,
                        0x00,
                    ][self.below(13)];
                    mutant.splice(at..at, [0xff, marker]);
                }
                4 => {
                    let length = self.below(9);
                    let end = (at + length).min(mutant.len());
                    mutant.drain(at..end);
                }
                _ => {
                    let at = self.below(mutant.len().min(from + 1));
                    mutant[at] = self.next() as u8;
                }
            }
            if mutant.len() <= from {
                break;
            }
        }
        mutant
    }
}

const ENCODED_JPEGS: [(&str, &[u8]); 14] = [
    (
        "progressive-420-203x141.jpg",
        include_bytes!("encoded-jpegs/progressive-420-203x141.jpg"),
    ),
    (
        "progressive-420-restarting-203x141.jpg",
        include_bytes!("encoded-jpegs/progressive-420-restarting-203x141.jpg"),
    ),
    (
        "progressive-422-96x64.jpg",
        include_bytes!("encoded-jpegs/progressive-422-96x64.jpg"),
    ),
    (
        "progressive-440-96x64.jpg",
        include_bytes!("encoded-jpegs/progressive-440-96x64.jpg"),
    ),
    (
        "progressive-444-61x47.jpg",
        include_bytes!("encoded-jpegs/progressive-444-61x47.jpg"),
    ),
    (
        "progressive-444-restarting-96x64.jpg",
        include_bytes!("encoded-jpegs/progressive-444-restarting-96x64.jpg"),
    ),
    (
        "progressive-dc-per-component-420-203x141.jpg",
        include_bytes!("encoded-jpegs/progressive-dc-per-component-420-203x141.jpg"),
    ),
    (
        "progressive-grey-203x141.jpg",
        include_bytes!("encoded-jpegs/progressive-grey-203x141.jpg"),
    ),
    (
        "progressive-grey-restarting-61x47.jpg",
        include_bytes!("encoded-jpegs/progressive-grey-restarting-61x47.jpg"),
    ),
    (
        "progressive-refining-optimised-444-96x64.jpg",
        include_bytes!("encoded-jpegs/progressive-refining-optimised-444-96x64.jpg"),
    ),
    (
        "scan-per-component-420-203x141.jpg",
        include_bytes!("encoded-jpegs/scan-per-component-420-203x141.jpg"),
    ),
    (
        "scan-per-component-444-96x64.jpg",
        include_bytes!("encoded-jpegs/scan-per-component-444-96x64.jpg"),
    ),
    (
        "scan-per-component-restarting-444-96x64.jpg",
        include_bytes!("encoded-jpegs/scan-per-component-restarting-444-96x64.jpg"),
    ),
    (
        "two-scans-444-96x64.jpg",
        include_bytes!("encoded-jpegs/two-scans-444-96x64.jpg"),
    ),
];

fn encoded_jpegs() -> Vec<(String, Vec<u8>)> {
    ENCODED_JPEGS
        .iter()
        .map(|(name, bytes)| ((*name).to_string(), bytes.to_vec()))
        .collect()
}

fn built_pictures() -> Vec<(String, Vec<u8>)> {
    let mut pictures = Vec::new();
    for (width, height) in [
        (1, 1),
        (7, 5),
        (16, 16),
        (17, 9),
        (33, 47),
        (95, 63),
        (130, 70),
    ] {
        for sampling in [(1, 1), (2, 1), (1, 2), (2, 2)] {
            for pattern in [1, 4] {
                let colour = jpegs::colour(width, height, sampling).with_pattern(pattern);
                for (coding, jpeg) in [
                    ("progressive", colour.clone().progressive(0)),
                    ("progressive repeated", colour.clone().progressive(2)),
                    ("scan per component", colour.clone().scan_per_component()),
                ] {
                    pictures.push((
                        format!("{coding} {width}x{height} {sampling:?} {pattern}"),
                        jpeg.encoded(),
                    ));
                    pictures.push((
                        format!("{coding} {width}x{height} {sampling:?} {pattern} restarting"),
                        jpeg.restarting_every(2).encoded(),
                    ));
                }
            }
        }
        pictures.push((
            format!("progressive grey {width}x{height}"),
            jpegs::grey(width, height)
                .with_pattern(2)
                .progressive(0)
                .encoded(),
        ));
        for transform in [None, Some(0), Some(1), Some(2)] {
            let four = jpegs::four_components(width, height, transform);
            pictures.push((
                format!("progressive four components {width}x{height} {transform:?}"),
                four.clone().progressive(0).encoded(),
            ));
            pictures.push((
                format!("scan per component four components {width}x{height} {transform:?}"),
                four.scan_per_component().encoded(),
            ));
        }
    }
    pictures
}

fn pictures_kept_by_scans() -> Vec<(String, Vec<u8>)> {
    let mut pictures = encoded_jpegs();
    pictures.extend(built_pictures());
    pictures
}

#[test]
fn every_progressive_or_multi_scan_picture_gives_the_fingerprint_of_the_held_decoder() {
    for (name, bytes) in pictures_kept_by_scans() {
        agreement(&name, &bytes);
        let (outcome, planes_made) = kept_outside(&bytes, None);
        assert!(
            planes_made > 0,
            "{name}: decoded without keeping planes, {outcome:?}"
        );
    }
}

#[test]
fn every_damaged_progressive_or_multi_scan_picture_gives_the_fingerprint_of_the_held_decoder_or_none_as_it_does()
 {
    let mut mutations = Mutations(0x0005_ca75);
    let mut panicked = 0;
    let mut compared = 0;
    for (name, bytes) in pictures_kept_by_scans() {
        for mutant in 0..MUTANTS_OF_EACH_PICTURE {
            let mutated = mutations.mutant_of(&bytes);
            match agreement(&format!("{name}, mutant {mutant}"), &mutated) {
                Agreement::Agrees => compared += 1,
                Agreement::TheHeldDecoderPanicked => panicked += 1,
            }
        }
    }
    assert!(
        compared > panicked * 20,
        "{compared} compared, {panicked} panicked"
    );
}

#[derive(Default)]
struct PlanesOutsideThePicture {
    held: PlanesInMemory,
    bytes_made: u64,
}

impl PicturePlanes<()> for PlanesOutsideThePicture {
    fn memory_held_for(&self, _plane_bytes: u64) -> u64 {
        0
    }

    fn planes(&mut self, lengths: &[u64]) -> Result<Vec<Plane>, ()> {
        self.bytes_made += lengths.iter().sum::<u64>();
        self.held.planes(lengths)
    }

    fn read(&mut self, plane: Plane, at: u64, into: &mut [u8]) -> Result<(), ()> {
        self.held.read(plane, at, into)
    }

    fn write(&mut self, plane: Plane, at: u64, bytes: &[u8]) -> Result<(), ()> {
        self.held.write(plane, at, bytes)
    }
}

fn kept_outside(bytes: &[u8], memory: Option<u64>) -> (Result<u64, NoFingerprint<()>>, u64) {
    let mut planes = PlanesOutsideThePicture::default();
    let outcome = picture_fingerprint(
        PictureFormat::Jpeg,
        Cursor::new(bytes),
        bytes.len() as u64,
        memory,
        |_| Ok(()),
        &mut planes,
    );
    (outcome, planes.bytes_made)
}

#[test]
fn a_progressive_or_multi_scan_jpeg_is_fingerprinted_within_memory_for_rows_with_its_planes_kept_outside()
 {
    for (name, jpeg) in [
        (
            "grey",
            jpegs::grey(2048, 1536).with_pattern(3).progressive(0),
        ),
        ("444", jpegs::colour(2048, 1536, (1, 1)).progressive(0)),
        ("420", jpegs::colour(2048, 1536, (2, 2)).progressive(1)),
        (
            "cmyk",
            jpegs::four_components(2048, 1536, Some(0)).progressive(0),
        ),
        (
            "422 per component",
            jpegs::colour(2048, 1536, (2, 1)).scan_per_component(),
        ),
        (
            "cmyk per component",
            jpegs::four_components(2048, 1536, Some(0)).scan_per_component(),
        ),
    ] {
        let bytes = jpeg.encoded();
        let memory = 3 * bytes.len() as u64 + 2 * 1024 * 1024;
        let (within, planes_made) = kept_outside(&bytes, Some(memory));
        assert_eq!(
            within,
            fingerprint(PictureFormat::Jpeg, &bytes, None),
            "{name}"
        );
        assert_ne!(
            within,
            Err(NoFingerprint::Refused(Refusal::MemoryLimit)),
            "{name}"
        );
        assert!(planes_made >= 2048 * 1536, "{name}: {planes_made}");
    }
}

#[derive(Default)]
struct PlanesOnlyCounted {
    bytes_asked: u64,
    planes: u32,
}

impl PicturePlanes<()> for PlanesOnlyCounted {
    fn memory_held_for(&self, _plane_bytes: u64) -> u64 {
        0
    }

    fn planes(&mut self, lengths: &[u64]) -> Result<Vec<Plane>, ()> {
        self.bytes_asked += lengths.iter().sum::<u64>();
        Ok(lengths
            .iter()
            .map(|_| {
                self.planes += 1;
                Plane(self.planes - 1)
            })
            .collect())
    }

    fn read(&mut self, _plane: Plane, _at: u64, _into: &mut [u8]) -> Result<(), ()> {
        Err(())
    }

    fn write(&mut self, _plane: Plane, _at: u64, _bytes: &[u8]) -> Result<(), ()> {
        Err(())
    }
}

fn plane_bytes_asked(bytes: &[u8]) -> u64 {
    let mut planes = PlanesOnlyCounted::default();
    let outcome = picture_fingerprint(
        PictureFormat::Jpeg,
        Cursor::new(bytes),
        bytes.len() as u64,
        None,
        |_| Ok(()),
        &mut planes,
    );
    assert_eq!(outcome, Err(NoFingerprint::PlanesNotKept(())));
    planes.bytes_asked
}

#[test]
fn no_picture_the_reference_fingerprints_keeps_more_plane_bytes_than_a_picture_may() {
    let mut largest = 0;
    for (width, height) in [
        (13_377, 13_377),
        (65_535, 2_730),
        (65_193, 2_745),
        (2_745, 65_193),
    ] {
        for jpeg in [
            jpegs::four_components(width, height, Some(0)).progressive(0),
            jpegs::four_components(width, height, Some(0)).scan_per_component(),
            jpegs::colour(width, height, (1, 1)).progressive(0),
            jpegs::colour(width, height, (2, 2)).progressive(0),
        ] {
            largest = largest.max(plane_bytes_asked(&jpeg.headers_only()));
        }
    }
    for (width, height) in [(23_170, 23_170), (65_273, 8_225), (8_225, 65_273)] {
        largest = largest.max(plane_bytes_asked(
            &jpegs::grey(width, height).progressive(0).headers_only(),
        ));
    }
    assert_eq!(largest, MOST_PLANE_BYTES_OF_A_PICTURE);
}
