use crate::hangul_document::raw_deflate;

pub const SIGNATURE: &[u8; 30] = b"HWP Document File V3.00 \x1a\x01\x02\x03\x04\x05";
pub const HEADERS_END_AT: usize = 1166;
pub const PICTURE_BLOCK: u32 = 1;
pub const OLE2_BLOCK: u32 = 2;
pub const LINKS_BLOCK: u32 = 3;
pub const PRESENTATION_BLOCK: u32 = 4;
pub const BOOKING_BLOCK: u32 = 5;
pub const BACKGROUND_PICTURE_BLOCK: u32 = 6;
pub const PREVIEW_PICTURE_BLOCK: u32 = 0x8000_0001;
pub const LINK_MACRO_BYTES: usize = 325;
const PASSWORD_AT: usize = 126;
const COMPRESSED_AT: usize = 154;
const FIRST_BLOCK_LENGTH_AT: usize = 156;
const FONT_LISTS: usize = 7;
const PARAGRAPH_BYTES: usize = 43;
const LINE_BYTES: usize = 14;
const END_OF_A_PARAGRAPH: u16 = 13;
const BYTES_BEFORE_A_PICTURE: usize = 32;
const BYTES_BEFORE_A_BACKGROUND_PICTURE: usize = 324;
const BYTES_BEFORE_A_LINKS_MACRO: usize = 288;
const BYTES_BEHIND_A_LINKS_MACRO: usize = 4;
const BOX: u16 = 10;
const DRAWING: u16 = 11;
const BOX_BYTES_BEFORE_ITS_CELLS: usize = 80;
const CELL_BYTES: usize = 27;
const DRAWING_BYTES_BEHIND_ITS_LENGTH: usize = 344;

#[derive(Clone, Default)]
pub struct Hangul3Document {
    pub password: u16,
    pub compressed: bool,
    pub first_block: Vec<u8>,
    pub body: Vec<u8>,
    pub behind_the_body: Vec<u8>,
}

impl Hangul3Document {
    #[must_use]
    pub fn compressed(body: Vec<u8>) -> Self {
        Self {
            compressed: true,
            body,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn headers(&self) -> Vec<u8> {
        let first_block_length = u16::try_from(self.first_block.len()).unwrap_or(u16::MAX);
        let mut headers = SIGNATURE.to_vec();
        headers.resize(PASSWORD_AT, 0);
        headers.extend(self.password.to_le_bytes());
        headers.resize(COMPRESSED_AT, 0);
        headers.push(u8::from(self.compressed));
        headers.resize(FIRST_BLOCK_LENGTH_AT, 0);
        headers.extend(first_block_length.to_le_bytes());
        headers.resize(HEADERS_END_AT, 0);
        headers
    }

    #[must_use]
    pub fn body_as_stored(&self) -> Vec<u8> {
        if self.compressed {
            raw_deflate(&self.body)
        } else {
            self.body.clone()
        }
    }

    #[must_use]
    pub fn file(&self) -> Vec<u8> {
        [
            self.headers(),
            self.first_block.clone(),
            self.body_as_stored(),
            self.behind_the_body.clone(),
        ]
        .concat()
    }
}

#[must_use]
pub fn body(paragraphs: &[Vec<u8>], blocks: &[Vec<u8>]) -> Vec<u8> {
    let no_fonts_and_no_styles = [0; 2 * (FONT_LISTS + 1)];
    [
        &no_fonts_and_no_styles[..],
        &paragraphs.concat(),
        &end_of_a_list(),
        &blocks.concat(),
        &end_of_the_blocks(),
    ]
    .concat()
}

#[must_use]
pub fn end_of_a_list() -> Vec<u8> {
    vec![0; PARAGRAPH_BYTES]
}

#[must_use]
pub fn end_of_the_blocks() -> Vec<u8> {
    vec![0; 8]
}

#[derive(Clone, Default)]
pub struct Characters {
    pub bytes: Vec<u8>,
    pub count: usize,
}

impl Characters {
    #[must_use]
    pub fn of(all: &[Self]) -> Self {
        Self {
            bytes: all.iter().flat_map(|each| each.bytes.clone()).collect(),
            count: all.iter().map(|each| each.count).sum(),
        }
    }
}

impl From<&[u8]> for Characters {
    fn from(ordinary: &[u8]) -> Self {
        Self {
            bytes: ordinary.to_vec(),
            count: ordinary.len() / 2,
        }
    }
}

impl<const N: usize> From<&[u8; N]> for Characters {
    fn from(ordinary: &[u8; N]) -> Self {
        Self::from(ordinary.as_slice())
    }
}

impl From<&Vec<u8>> for Characters {
    fn from(ordinary: &Vec<u8>) -> Self {
        Self::from(ordinary.as_slice())
    }
}

#[must_use]
pub fn paragraph(characters: impl Into<Characters>) -> Vec<u8> {
    let Characters { bytes, count } = characters.into();
    let [low, high] = u16::try_from(count.saturating_add(1))
        .unwrap_or(u16::MAX)
        .to_le_bytes();
    let mut paragraph = vec![1, low, high, 1, 0];
    paragraph.resize(PARAGRAPH_BYTES + LINE_BYTES, 0);
    paragraph.extend(bytes);
    paragraph.extend(END_OF_A_PARAGRAPH.to_le_bytes());
    paragraph
}

#[must_use]
pub fn special_character(character: u16, bytes_behind_it: &[u8]) -> Characters {
    let code = character.to_le_bytes();
    let count = characters_counted_for(character);
    let mut bytes = [&code[..], bytes_behind_it].concat();
    let closing = count.saturating_sub(1).saturating_mul(code.len());
    if let Some(closing) = bytes.get_mut(closing..).and_then(<[u8]>::first_chunk_mut) {
        *closing = code;
    }
    Characters { bytes, count }
}

const fn characters_counted_for(character: u16) -> usize {
    match character {
        7 => 42,
        8 => 48,
        22 => 12,
        23 => 5,
        24 | 25 => 3,
        26 => 123,
        28 => 32,
        30 | 31 => 2,
        _ => 4,
    }
}

#[must_use]
pub fn text_box(cells: &[Vec<u8>]) -> Characters {
    let count = u16::try_from(cells.len()).unwrap_or(u16::MAX).to_le_bytes();
    let mut text_box = special_character(BOX, &[0; 6 + BOX_BYTES_BEFORE_ITS_CELLS]);
    let bytes = &mut text_box.bytes;
    bytes.extend(count);
    bytes.extend([0; 2]);
    for _ in cells {
        bytes.extend([0; CELL_BYTES]);
    }
    for cell in cells {
        bytes.extend(cell);
        bytes.extend(end_of_a_list());
    }
    bytes.extend(end_of_a_list());
    text_box
}

#[must_use]
pub fn drawing(data: &[u8]) -> Characters {
    let mut drawing = special_character(DRAWING, &[0; 6]);
    for part in [
        &length_of(data)[..],
        &[0; DRAWING_BYTES_BEHIND_ITS_LENGTH],
        data,
        &end_of_a_list(),
    ] {
        drawing.bytes.extend(part);
    }
    drawing
}

#[must_use]
pub fn block(id: u32, contents: &[u8]) -> Vec<u8> {
    [&id.to_le_bytes()[..], &length_of(contents), contents].concat()
}

#[must_use]
pub fn picture(contents: &[u8]) -> Vec<u8> {
    block(
        PICTURE_BLOCK,
        &[&[0; BYTES_BEFORE_A_PICTURE][..], contents].concat(),
    )
}

#[must_use]
pub fn background_picture(contents: &[u8]) -> Vec<u8> {
    block(
        BACKGROUND_PICTURE_BLOCK,
        &[&[0; BYTES_BEFORE_A_BACKGROUND_PICTURE][..], contents].concat(),
    )
}

#[must_use]
pub fn links(macros: &[[u8; LINK_MACRO_BYTES]]) -> Vec<u8> {
    let links: Vec<u8> = macros
        .iter()
        .flat_map(|of_the_link| {
            [
                &[0; BYTES_BEFORE_A_LINKS_MACRO][..],
                of_the_link,
                &[0; BYTES_BEHIND_A_LINKS_MACRO],
            ]
            .concat()
        })
        .collect();
    block(LINKS_BLOCK, &links)
}

#[must_use]
pub fn checksum_and_length(body: &[u8]) -> Vec<u8> {
    [[0; 4], length_of(body)].concat()
}

fn length_of(contents: &[u8]) -> [u8; 4] {
    u32::try_from(contents.len())
        .unwrap_or(u32::MAX)
        .to_le_bytes()
}
