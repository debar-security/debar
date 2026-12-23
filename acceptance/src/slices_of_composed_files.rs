use std::io::Write as _;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::Outcome;
use crate::jpeg_pictures::colour;
use crate::ole2_document::{Node, ole2_document};
use crate::rar_archives::{Entry, Format, rar_archive};
use crate::scan_speed::{SliceRandom, prose, web_page, windows_program};
use crate::seven_zip_archive::crc32;
use crate::vba_project::{Module, compressed, dir_stream, minimal_vba_project_stream};
use crate::zip_archive::{Member, zip_archive};
use crate::{rar3_compression, rar5_compression};

const MEMBER_LENGTH: usize = 8192;
const MACRO_LENGTH: usize = 8192;
const PICTURE_SIZES: [(u16, u16); 6] = [
    (64, 64),
    (320, 240),
    (512, 355),
    (794, 1123),
    (1024, 768),
    (1632, 1056),
];
const LINE_HEIGHT: usize = 24;
const GLYPHS: usize = 48;
const GLYPH_WIDTH: usize = 8;
const GLYPH_HEIGHT: usize = 12;
const BYTES_PER_PIXEL: usize = 3;
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const EIGHT_BIT_RGB: [u8; 5] = [8, 2, 0, 0, 0];
const FILTERED_BY_THE_PIXEL_TO_THE_LEFT: u8 = 1;

pub(crate) fn png_pictures(random: &mut SliceRandom) -> Outcome<Vec<Vec<u8>>> {
    let mut pictures = Vec::new();
    for (width, height) in PICTURE_SIZES {
        pictures.push(png(width, height, &page_of_text(random, width, height))?);
        pictures.push(png(width, height, &shaded_scene(random, width, height))?);
    }
    Ok(pictures)
}

pub(crate) fn jpeg_pictures() -> Vec<Vec<u8>> {
    PICTURE_SIZES
        .into_iter()
        .zip(1..)
        .flat_map(|((width, height), pattern)| {
            [(2, 2), (1, 1)].map(|luma_sampling| {
                colour(width, height, luma_sampling)
                    .with_pattern(pattern)
                    .encoded()
            })
        })
        .collect()
}

fn page_of_text(random: &mut SliceRandom, width: u16, height: u16) -> Vec<u8> {
    let glyphs: Vec<[[u8; GLYPH_WIDTH]; GLYPH_HEIGHT]> = (0..GLYPHS)
        .map(|_| {
            [[(); GLYPH_WIDTH]; GLYPH_HEIGHT].map(|row| {
                row.map(|()| {
                    if random.below(4) == 0 {
                        random.byte()
                    } else {
                        u8::MAX
                    }
                })
            })
        })
        .collect();
    let columns = usize::from(width).div_ceil(GLYPH_WIDTH);
    let mut pixels = Vec::new();
    let mut rows_left = usize::from(height);
    while rows_left > 0 {
        let line: Vec<_> = (0..columns)
            .filter_map(|_| glyphs.get(random.below(GLYPHS)))
            .collect();
        for row in 0..LINE_HEIGHT.min(rows_left) {
            let levels = line
                .iter()
                .flat_map(|glyph| glyph.get(row).copied().unwrap_or([u8::MAX; GLYPH_WIDTH]));
            for level in levels.take(usize::from(width)) {
                pixels.extend_from_slice(&[level; BYTES_PER_PIXEL]);
            }
        }
        rows_left = rows_left.saturating_sub(LINE_HEIGHT);
    }
    pixels
}

fn shaded_scene(random: &mut SliceRandom, width: u16, height: u16) -> Vec<u8> {
    let mut pixels = Vec::new();
    for row in 0..height {
        for column in 0..width {
            let noise = u8::from(random.below(16) == 0);
            let [across, _] = (column / 4).to_le_bytes();
            let [down, _] = (row / 4).to_le_bytes();
            pixels.extend_from_slice(&[
                across.wrapping_add(noise),
                down.wrapping_add(noise),
                across.wrapping_add(down),
            ]);
        }
    }
    pixels
}

fn png(width: u16, height: u16, pixels: &[u8]) -> Outcome<Vec<u8>> {
    let mut rows = ZlibEncoder::new(Vec::new(), Compression::default());
    for row in pixels.chunks(usize::from(width).saturating_mul(BYTES_PER_PIXEL)) {
        let left = std::iter::repeat_n(&0, BYTES_PER_PIXEL).chain(row);
        let filtered: Vec<u8> = row
            .iter()
            .zip(left)
            .map(|(level, left)| level.wrapping_sub(*left))
            .collect();
        rows.write_all(&[FILTERED_BY_THE_PIXEL_TO_THE_LEFT])?;
        rows.write_all(&filtered)?;
    }
    let mut header = u32::from(width).to_be_bytes().to_vec();
    header.extend(u32::from(height).to_be_bytes());
    header.extend(EIGHT_BIT_RGB);
    let mut picture = PNG_SIGNATURE.to_vec();
    picture.extend(png_chunk(*b"IHDR", &header)?);
    picture.extend(png_chunk(*b"IDAT", &rows.finish()?)?);
    picture.extend(png_chunk(*b"IEND", &[])?);
    Ok(picture)
}

fn png_chunk(kind: [u8; 4], data: &[u8]) -> Outcome<Vec<u8>> {
    let mut named = kind.to_vec();
    named.extend(data);
    let mut chunk = u32::try_from(data.len())?.to_be_bytes().to_vec();
    chunk.extend(&named);
    chunk.extend(crc32(&named).to_be_bytes());
    Ok(chunk)
}

fn members(random: &mut SliceRandom, words: &[String], length: usize) -> Vec<(String, Vec<u8>)> {
    (0..length.div_ceil(MEMBER_LENGTH))
        .map(|index| {
            let (extension, contents) = match index % 4 {
                0 => ("txt", prose(random, words, MEMBER_LENGTH)),
                1 => ("bin", random.bytes(MEMBER_LENGTH)),
                2 => ("html", web_page(random, words, MEMBER_LENGTH)),
                _ => ("exe", windows_program(random, MEMBER_LENGTH)),
            };
            (format!("member-{index}.{extension}"), contents)
        })
        .collect()
}

pub(crate) fn zip_of_members(random: &mut SliceRandom, words: &[String], length: usize) -> Vec<u8> {
    let members: Vec<Member> = members(random, words, length)
        .iter()
        .map(|(name, contents)| Member::deflated(name, contents))
        .collect();
    zip_archive(&members)
}

pub(crate) fn rar_of_members(
    random: &mut SliceRandom,
    words: &[String],
    length: usize,
    format: Format,
) -> Vec<u8> {
    let entries: Vec<Entry> = members(random, words, length)
        .iter()
        .map(|(name, contents)| {
            Entry::file(name, contents).packed_as(match format {
                Format::Rar4 => rar3_compression::compressed(contents),
                Format::Rar5 => rar5_compression::compressed(contents),
            })
        })
        .collect();
    rar_archive(format, &entries)
}

pub(crate) fn ooxml_document(random: &mut SliceRandom, words: &[String], length: usize) -> Vec<u8> {
    let mut body = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>",
    );
    while body.len() < length {
        body.push_str("<w:p><w:pPr><w:pStyle w:val=\"BodyText\"/></w:pPr><w:r><w:t>");
        body.push_str(&String::from_utf8_lossy(&prose(random, words, 200)));
        body.push_str("</w:t></w:r></w:p>");
    }
    body.push_str("</w:body></w:document>");
    zip_archive(&[
        Member::deflated("[Content_Types].xml", b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>"),
        Member::deflated("_rels/.rels", b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>"),
        Member::deflated("word/document.xml", body.as_bytes()),
    ])
}

pub(crate) fn ole2_office_document(
    random: &mut SliceRandom,
    words: &[String],
    length: usize,
) -> Vec<u8> {
    let module = Module {
        name: "Module1".to_owned(),
        source: Vec::new(),
    };
    let macros = Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream("dir", &compressed(&dir_stream("VBAProject", &[module]))),
            Node::stream("Module1", &compressed(&prose(random, words, MACRO_LENGTH))),
        ],
    );
    ole2_document(&[
        Node::stream("WordDocument", &prose(random, words, length)),
        Node::stream("1Table", &random.bytes(length / 4)),
        Node::stream("\u{5}SummaryInformation", &random.bytes(MEMBER_LENGTH / 2)),
        Node::storage("Macros", vec![macros]),
    ])
}
