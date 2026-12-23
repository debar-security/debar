use crate::hangul3_document::{
    Hangul3Document, background_picture, block, body, checksum_and_length, drawing, paragraph,
    picture, special_character, text_box,
};

const LENGTH_BYTES: usize = 2;
const LARGEST_INPUT: usize = 128 * 1024;
const COMPRESSED: u8 = 0x1;
const PASSWORD: u8 = 0x2;
const BODY_AS_GIVEN: u8 = 0x4;
const WITH_ITS_LENGTH_BEHIND_IT: u8 = 0x8;

#[derive(Default)]
struct Chosen {
    first_block: Vec<u8>,
    paragraphs: Vec<Vec<u8>>,
    blocks: Vec<Vec<u8>>,
    behind_the_body: Vec<u8>,
}

impl Chosen {
    fn add(&mut self, kind: u8, contents: &[u8]) {
        let id = u32::from(kind >> 4);
        match kind % 11 {
            0 => self.first_block.extend_from_slice(contents),
            1 => self.paragraphs.push(contents.to_vec()),
            2 => self.paragraphs.push(paragraph(contents)),
            3 => self.paragraphs.push(paragraph(&drawing(contents))),
            4 => self
                .paragraphs
                .push(paragraph(&text_box(&[paragraph(contents)]))),
            5 => self
                .paragraphs
                .push(paragraph(&special_character(u16::from(kind), contents))),
            6 => self.blocks.push(block(id, contents)),
            7 => self.blocks.push(picture(contents)),
            8 => self.blocks.push(background_picture(contents)),
            9 => self.blocks.push(contents.to_vec()),
            _ => self
                .behind_the_body
                .extend(block(0x8000_0000 | id, contents)),
        }
    }
}

fn piece_of(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (kind, rest) = input.split_first()?;
    let (length, rest) = rest.split_first_chunk::<LENGTH_BYTES>()?;
    let length = usize::from(u16::from_le_bytes(*length)).min(rest.len());
    let (contents, rest) = rest.split_at_checked(length)?;
    Some((*kind, contents, rest))
}

#[must_use]
pub fn hangul3_document_from(flags: u8, input: &[u8]) -> Vec<u8> {
    let input = input.get(..LARGEST_INPUT).unwrap_or(input);
    let mut chosen = Chosen::default();
    let mut rest = input;
    while let Some((kind, contents, after)) = piece_of(rest) {
        chosen.add(kind, contents);
        rest = after;
    }
    let body = if flags & BODY_AS_GIVEN == 0 {
        body(&chosen.paragraphs, &chosen.blocks)
    } else {
        input.to_vec()
    };
    let mut behind_the_body = Vec::new();
    if flags & WITH_ITS_LENGTH_BEHIND_IT != 0 {
        behind_the_body.extend(checksum_and_length(&body));
    }
    behind_the_body.extend(chosen.behind_the_body);
    Hangul3Document {
        password: u16::from(flags & PASSWORD),
        compressed: flags & COMPRESSED != 0,
        first_block: chosen.first_block,
        body,
        behind_the_body,
    }
    .file()
}
