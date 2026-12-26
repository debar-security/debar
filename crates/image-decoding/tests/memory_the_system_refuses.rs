#![forbid(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

#[path = "../../../acceptance/tests/builders/bmps.rs"]
mod bmps;
#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;
#[path = "../../../acceptance/tests/builders/pictures.rs"]
mod pictures;
#[path = "../../../acceptance/tests/builders/tiffs.rs"]
mod tiffs;

use std::alloc::System;
use std::io::Cursor;
use std::sync::Mutex;

use cap::Cap;
use debar_image_decoding::{NoFingerprint, PictureFormat, Refusal, picture_fingerprint};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

static ONE_LIMIT_AT_A_TIME: Mutex<()> = Mutex::new(());

const LEAST_THE_SYSTEM_GRANTS: usize = 1 << 12;
const MOST_THE_SYSTEM_GRANTS: usize = 256 << 20;
const PROFILE_BYTES: usize = 48 << 20;
const LARGE_PART_BYTES: usize = (1 << 20) + 9;
const WHOLE_BUFFER_BYTES: usize = 1 << 20;
const SHORT_TEXT_BYTES: usize = 100_000;
const SHORT_TEXTS: usize = 15;
const PROFILE_AT_THE_REFERENCE_BOUND_BYTES: usize = 511 << 20;
const PROFILE_THAT_COULD_INFLATE_PAST_THE_REFERENCE_BOUND_BYTES: usize = 540_000;
const COLOUR_PROFILES_THAT_DOUBLE_THEIR_LIST: usize = (1 << 16) + 9;
const SHORTEST_COLOUR_PROFILE_KEPT: &[u8] = b"\xff\xe2\0\x11ICC_PROFILE\0\x01\x01a";
const SMALL_PARTS: usize = 40_000;
const MANY_ENTRIES: u16 = 30_000;
const ICC_PROFILE: u16 = 34_675;
const REFUSED: Result<u64, NoFingerprint<()>> = Err(NoFingerprint::Refused(Refusal::MemoryLimit));

fn fingerprint_within(bytes: &[u8], memory: Option<u64>) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        PictureFormat::recognised(bytes.len() as u64, bytes).unwrap(),
        Cursor::new(bytes),
        bytes.len() as u64,
        memory,
        |_| Ok(()),
    )
}

fn fingerprint_unbounded(bytes: &[u8]) -> Result<u64, NoFingerprint<()>> {
    fingerprint_within(bytes, None)
}

fn fingerprint_where_the_system_grants(
    bytes: &[u8],
    memory: Option<u64>,
    granted: usize,
) -> Result<u64, NoFingerprint<()>> {
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(granted))
        .unwrap();
    let outcome = fingerprint_within(bytes, memory);
    ALLOCATOR.set_limit(usize::MAX).unwrap();
    outcome
}

fn tile_of_a_padded_row(columns: u32, samples: u16) -> Vec<u8> {
    tiffs::rgb_float(1, 1, samples)
        .predicted(3)
        .tiled(columns, 1)
        .with_chunk_data(vec![vec![0; 16]])
        .encoded()
}

fn png_after(chunks: &[u8]) -> Vec<u8> {
    let rows = pictures::grid(96, 64, |x, y| (x * 3 + y * 7) % 256)
        .into_iter()
        .map(|row| row.into_iter().map(|value| vec![value]).collect())
        .collect();
    pictures::png(96, 64, 0, 8, &rows, false, chunks)
}

fn png_with_an_inflated_profile() -> Vec<u8> {
    let mut profile = b"profile\0\0".to_vec();
    profile.extend(tiffs::deflated(&vec![0; PROFILE_BYTES]));
    png_after(&pictures::chunk(b"iCCP", &profile))
}

fn png_with_a_long_header(chunks: &[u8]) -> Vec<u8> {
    let png = png_after(chunks);
    let (header, after) = png.split_at(33);
    let mut fields = header.get(16..29).unwrap().to_vec();
    fields.resize(LARGE_PART_BYTES, 0);
    let mark = header.get(..8).unwrap();
    [mark, &pictures::chunk(b"IHDR", &fields), after].concat()
}

fn pngs_whose_metadata_is_held_together() -> Vec<(String, Vec<u8>)> {
    let filling = |kept: usize, copied: usize| {
        [
            pictures::chunk(b"eXIf", &vec![0; kept]),
            pictures::chunk(b"bKGD", &vec![0; copied]),
        ]
        .concat()
    };
    let header_buffer = LARGE_PART_BYTES.next_power_of_two();
    let texts = pictures::chunk(b"iTXt", b"a\0\0\0\0\0").repeat(SMALL_PARTS);
    let profile = vec![b'a'; PROFILE_THAT_COULD_INFLATE_PAST_THE_REFERENCE_BOUND_BYTES];
    [
        ("a png of a long header", png_with_a_long_header(&[])),
        (
            "a png after an eXIf that fills the header's buffer and a bKGD that doubles it",
            png_with_a_long_header(&filling(header_buffer, 2 * header_buffer)),
        ),
        (
            "a png after an eXIf and a bKGD that each fill their buffer",
            png_after(&filling(WHOLE_BUFFER_BYTES, WHOLE_BUFFER_BYTES)),
        ),
        (
            "a png after small texts the reference's bound counts",
            png_after(&[pictures::chunk(b"iCCP", &profile), texts].concat()),
        ),
        (
            "a png with an inflated profile",
            png_with_an_inflated_profile(),
        ),
    ]
    .map(|(name, bytes)| (name.to_owned(), bytes))
    .into()
}

fn tall_png() -> Vec<u8> {
    let rows = pictures::grid(96, 8_000, |x, y| (x * 3 + y * 7) % 256)
        .into_iter()
        .map(|row| row.into_iter().map(|value| vec![value]).collect())
        .collect();
    pictures::png(96, 8_000, 0, 8, &rows, false, &[])
}

fn wide_png_of_deep_pixels() -> Vec<u8> {
    let rows = pictures::grid(43_200, 40, |x, y| (x * 3 + y * 7) % 65_536)
        .into_iter()
        .map(|row| row.into_iter().map(|value| vec![value; 4]).collect())
        .collect();
    pictures::png(43_200, 40, 6, 16, &rows, false, &[])
}

fn pngs_with_every_chunk_large() -> Vec<(String, Vec<u8>)> {
    let kinds: [(&[u8], &[u8]); 21] = [
        (b"tEXt", b"a\0"),
        (b"zTXt", b"a\0\0"),
        (b"iTXt", b"a\0\0\0\0\0"),
        (b"eXIf", b""),
        (b"iCCP", b"a\0\0"),
        (b"PLTE", b""),
        (b"tRNS", b""),
        (b"sBIT", b""),
        (b"bKGD", b""),
        (b"acTL", b"\0\0\0\x01\0\0\0\0"),
        (b"fcTL", b"\0\0\0\0"),
        (b"pHYs", b""),
        (b"gAMA", b""),
        (b"cHRM", b""),
        (b"sRGB", b"\0"),
        (b"cICP", b""),
        (b"mDCV", b""),
        (b"cLLI", b""),
        (b"hIST", b""),
        (b"sPLT", b""),
        (b"prVt", b""),
    ];
    let mut every = Vec::new();
    for (kind, start) in kinds {
        for filler in [0xe9, b'a'] {
            let mut data = start.to_vec();
            data.resize(LARGE_PART_BYTES, filler);
            let large = pictures::chunk(kind, &data);
            let exif = pictures::chunk(b"eXIf", &data);
            let name = String::from_utf8_lossy(kind);
            every.push((
                format!("a png after a large {name} of {filler}"),
                png_after(&large),
            ));
            every.push((
                format!("a png after a large eXIf and {name} of {filler}"),
                png_after(&[exif, large].concat()),
            ));
        }
        every.push((
            format!("a png after small {}", String::from_utf8_lossy(kind)),
            png_after(&pictures::chunk(kind, start).repeat(SMALL_PARTS)),
        ));
    }
    every
}

fn gifs_with_every_extension_large() -> Vec<(String, Vec<u8>)> {
    let gif = pictures::study_fixture(pictures::STUDY_GIF);
    let after_the_palette = 13 + 3 * (2 << (gif.get(10).unwrap() & 7));
    let (before, after) = gif.split_at(after_the_palette);
    let extensions: [(&str, &[u8]); 5] = [
        ("comment", b"\x21\xfe"),
        ("text", b"\x21\x01"),
        ("xmp", b"\x21\xff\x0bXMP DataXMP"),
        ("colour profile", b"\x21\xff\x0bICCRGBG1012"),
        ("application", b"\x21\xff\x0bNETSCAPE2.0"),
    ];
    extensions
        .into_iter()
        .map(|(name, start)| {
            let data = pictures::sub_blocks(&vec![b'a'; LARGE_PART_BYTES]);
            (
                format!("a gif after a large {name} extension"),
                [before, start, &data, after].concat(),
            )
        })
        .collect()
}

fn jpegs_and_tiffs_with_every_segment_repeated() -> Vec<(String, Vec<u8>)> {
    let mut every = Vec::new();
    let shortest_profile = (
        "the shortest colour profiles kept",
        SHORTEST_COLOUR_PROFILE_KEPT.repeat(COLOUR_PROFILES_THAT_DOUBLE_THEIR_LIST),
    );
    for (name, segment) in jpegs::segments_of_every_kind()
        .into_iter()
        .chain([shortest_profile])
    {
        let segments = jpegs::repeated_to(&segment, LARGE_PART_BYTES);
        for (coding, jpeg) in [
            ("of one scan", jpegs::colour(96, 64, (2, 2))),
            (
                "of a scan a component",
                jpegs::colour(96, 64, (2, 2)).scan_per_component(),
            ),
        ] {
            every.push((
                format!("a jpeg {coding} after {name}, repeated"),
                jpegs::with_segments(
                    &jpeg.encoded(),
                    &segments,
                    &jpegs::SegmentsPlace::BeforeTheFrame,
                ),
            ));
        }
        every.push((
            format!("a tiff of a jpeg strip after {name}, repeated"),
            tiffs::tiff_of_a_jpeg_strip_with_segments(&segments),
        ));
        every.push((
            format!("a tiff of a jpeg strip of no frame but {name}, repeated"),
            tiffs::grey8(16, 16)
                .compressed(tiffs::JPEG)
                .with_chunk_data(vec![[&[0xff, 0xd8][..], &segments].concat()])
                .encoded(),
        ));
    }
    every
}

fn tiffs_with_every_value_list_long() -> Vec<(String, Vec<u8>)> {
    let mut every: Vec<(String, Vec<u8>)> = [
        tiffs::BITS_PER_SAMPLE,
        tiffs::COMPRESSION,
        tiffs::STRIP_OFFSETS,
        tiffs::STRIP_BYTE_COUNTS,
        tiffs::COLOR_MAP,
        tiffs::EXTRA_SAMPLES,
        tiffs::SAMPLE_FORMAT,
        tiffs::JPEG_TABLES,
        ICC_PROFILE,
    ]
    .into_iter()
    .flat_map(|tag| {
        [tiffs::BYTE, tiffs::SHORT, tiffs::LONG, tiffs::ASCII].map(|kind| {
            (
                format!("a tiff whose entry {tag} is a long list of type {kind}"),
                tiffs::rgb8(96, 64)
                    .with(tiffs::bytes_entry(tag, kind, &vec![b'1'; LARGE_PART_BYTES]))
                    .encoded(),
            )
        })
    })
    .collect();
    let mut many_entries = tiffs::grey8(2_048, 2_048).without_rows_per_strip();
    for tag in 0..MANY_ENTRIES {
        many_entries = many_entries.appended(tiffs::entry(1_000 + tag, tiffs::BYTE, &[1]));
    }
    every.push((
        "a tiff of many entries and one large strip".to_owned(),
        many_entries.encoded(),
    ));
    every
}

fn wide_and_tall_pictures() -> Vec<(String, Vec<u8>)> {
    [
        ("a wide png of deep pixels", wide_png_of_deep_pixels()),
        ("a tall png", tall_png()),
        (
            "a wide bmp",
            bmps::true_colour(bmps::INFO_HEADER, 60_000, 40, 24).encoded(),
        ),
        (
            "a wide bmp of a palette",
            bmps::paletted(bmps::INFO_HEADER, 60_000, 40, 8).encoded(),
        ),
        ("a wide jpeg", jpegs::grey(60_000, 40).encoded()),
        ("a wide tiff", tiffs::grey8(60_000, 40).encoded()),
    ]
    .map(|(name, bytes)| (name.to_owned(), bytes))
    .into()
}

fn pictures_of_every_format() -> Vec<(String, Vec<u8>)> {
    let named = |(name, bytes): (&'static str, Vec<u8>)| (name.to_owned(), bytes);
    let mut every: Vec<(String, Vec<u8>)> = pictures::study_fixtures()
        .into_iter()
        .chain(bmps::bmp_fixtures())
        .chain(jpegs::jpeg_fixtures())
        .chain(tiffs::tiff_fixtures())
        .filter(|(_, bytes)| PictureFormat::recognised(bytes.len() as u64, bytes).is_some())
        .map(named)
        .collect();
    every.extend(
        [
            (
                "a wide png",
                pictures::damaged_png_just_under_the_reference_bound(),
            ),
            (
                "a bmp declaring much",
                bmps::bmp_declaring_a_large_picture(),
            ),
            ("a tall bmp of runs", bmps::tall_bmp(true)),
            (
                "a jpeg declaring much",
                jpegs::jpeg_declaring_a_large_picture(),
            ),
            (
                "a tiff declaring much",
                tiffs::tiff_declaring_a_large_picture(),
            ),
            ("a tall tiff in one strip", tiffs::tall_tiff(true)),
            (
                "a tiff of one jpeg strip",
                tiffs::tiff_of_one_jpeg_strip(2_048),
            ),
            (
                "a tiff of a long value list",
                tiffs::tiff_of_a_long_value_list(1_000_000),
            ),
            ("a tile of a padded row", tile_of_a_padded_row(8_000_000, 3)),
        ]
        .map(named),
    );
    every
}

#[test]
fn a_picture_whose_memory_the_system_refuses_is_refused_and_the_process_goes_on() {
    let _held = ONE_LIMIT_AT_A_TIME.lock().unwrap();
    for (name, bytes) in pictures_of_every_format() {
        let whole = fingerprint_unbounded(&bytes);
        let mut granted = LEAST_THE_SYSTEM_GRANTS;
        while granted <= MOST_THE_SYSTEM_GRANTS {
            let outcome = fingerprint_where_the_system_grants(&bytes, None, granted);
            assert!(
                outcome == whole || outcome == REFUSED,
                "{name}: {outcome:?} where the system grants {granted} bytes, not {whole:?}"
            );
            granted = granted.saturating_add(granted / 4);
        }
    }
}

fn assert_no_more_is_held_than_was_counted(
    name: &str,
    bytes: &[u8],
    memory: impl Fn(usize) -> Option<u64>,
) {
    let within = |granted| fingerprint_where_the_system_grants(bytes, memory(granted), granted);
    let mut refused = 0;
    let mut granted = LEAST_THE_SYSTEM_GRANTS;
    while within(granted) == REFUSED {
        refused = granted;
        granted *= 2;
    }
    while refused > 0 && granted - refused > granted / 1_024 {
        let between = refused.midpoint(granted);
        if within(between) == REFUSED {
            refused = between;
        } else {
            granted = between;
        }
    }
    assert_eq!(
        within(granted),
        fingerprint_unbounded(bytes),
        "{name}: within the {granted} bytes counted"
    );
}

#[test]
fn a_picture_holds_no_more_than_was_counted_before_at_any_size_and_unbounded() {
    let _held = ONE_LIMIT_AT_A_TIME.lock().unwrap();
    for (name, bytes) in pngs_with_every_chunk_large()
        .into_iter()
        .chain(pngs_whose_metadata_is_held_together())
        .chain(gifs_with_every_extension_large())
        .chain(jpegs_and_tiffs_with_every_segment_repeated())
        .chain(tiffs_with_every_value_list_long())
        .chain(wide_and_tall_pictures())
    {
        assert_no_more_is_held_than_was_counted(&name, &bytes, |_| None);
        assert_no_more_is_held_than_was_counted(&name, &bytes, |size| Some(size as u64));
    }
}

#[test]
fn a_png_is_fingerprinted_within_a_size_its_texts_alone_would_pass() {
    let _held = ONE_LIMIT_AT_A_TIME.lock().unwrap();
    let texts = pictures::chunk(b"iTXt", b"a\0\0\0\0\0").repeat(SMALL_PARTS);
    let size = 1 << 20;
    assert_eq!(
        fingerprint_where_the_system_grants(&png_after(&texts), Some(size as u64), size),
        fingerprint_unbounded(&png_after(&[])),
    );
}

#[test]
fn texts_debar_does_not_keep_still_count_towards_the_reference_bound() {
    let _held = ONE_LIMIT_AT_A_TIME.lock().unwrap();
    let mut profile = b"profile\0\0".to_vec();
    profile.extend(tiffs::deflated(&vec![
        0;
        PROFILE_AT_THE_REFERENCE_BOUND_BYTES
    ]));
    let profile = pictures::chunk(b"iCCP", &profile);
    let text = [b"a\0", &vec![b'a'; SHORT_TEXT_BYTES][..]].concat();
    let texts = pictures::chunk(b"tEXt", &text).repeat(SHORT_TEXTS);
    assert_eq!(
        fingerprint_unbounded(&png_after(&profile)),
        fingerprint_unbounded(&png_after(&[])),
    );
    assert_eq!(
        fingerprint_unbounded(&png_after(&[profile, texts].concat())),
        Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound)),
    );
}

#[test]
fn a_tiff_whose_row_needs_more_than_any_system_grants_is_refused() {
    let _held = ONE_LIMIT_AT_A_TIME.lock().unwrap();
    for samples in [3, 4] {
        for columns in [400_000_000, 1_000_000_000, u32::MAX] {
            assert_eq!(
                fingerprint_where_the_system_grants(
                    &tile_of_a_padded_row(columns, samples),
                    None,
                    4 << 30
                ),
                REFUSED,
                "{columns} columns of {samples} samples"
            );
        }
    }
}
