use std::io::Write as _;

use acceptance::bzip2_files::bzip2_file;
use acceptance::vba_project::compressed;
use acceptance::xz_files::{Check, compressed_xz_file};
use base64ct::{Base64, Encoding as _};
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};

use crate::assembling::{Assembly, FilePart};

const MOST_COPIES_INSIDE_A_SCALED_REPEAT: u32 = 16;
const MOST_FIXED_COPIES: u32 = 256;
const BASE64_LINE: usize = 76;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    pub assembly: Assembly,
    pub parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub name: Vec<Piece>,
    pub contents: Vec<Piece>,
    pub times: Times,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    Literal(Vec<u8>),
    Number(Numbering),
    Repeated {
        body: Vec<Piece>,
        times: Times,
    },
    Nested {
        open: Vec<Piece>,
        core: Vec<Piece>,
        close: Vec<Piece>,
        times: Times,
    },
    Coded {
        code: Code,
        body: Vec<Piece>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Times {
    Fixed(u32),
    Scaled(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Numbering {
    pub written_as: NumberForm,
    pub first: u32,
    pub step: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberForm {
    Decimal,
    Hexadecimal { digits: u8 },
    Letters,
    LittleEndian { bytes: u8 },
    BigEndian { bytes: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    Zlib,
    Deflate,
    Gzip,
    Bzip2,
    Xz,
    Base64Lines,
    VbaChunks,
}

pub const EVERY_CODE: [Code; 7] = [
    Code::Zlib,
    Code::Deflate,
    Code::Gzip,
    Code::Bzip2,
    Code::Xz,
    Code::Base64Lines,
    Code::VbaChunks,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub parts: Vec<FilePart>,
    pub written: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLarge;

struct Writer {
    scale: u32,
    written: usize,
    most: usize,
}

#[derive(Clone, Copy)]
struct Place {
    index: u32,
    inside_a_scaled_repeat: bool,
}

impl Times {
    fn at(self, scale: u32, place: Place) -> u32 {
        match self {
            Self::Fixed(count) => count.min(MOST_FIXED_COPIES),
            Self::Scaled(share) if place.inside_a_scaled_repeat => {
                share.min(MOST_COPIES_INSIDE_A_SCALED_REPEAT)
            }
            Self::Scaled(share) => share.saturating_mul(scale),
        }
    }

    #[must_use]
    pub const fn is_scaled(self) -> bool {
        matches!(self, Self::Scaled(_))
    }
}

impl Recipe {
    #[must_use]
    pub fn of_one_file(contents: Vec<Piece>) -> Self {
        Self {
            assembly: Assembly::OneFile,
            parts: vec![Part {
                name: Vec::new(),
                contents,
                times: Times::Fixed(1),
            }],
        }
    }

    pub fn built(&self, scale: u32, most_bytes: usize) -> Result<Built, TooLarge> {
        let mut writer = Writer {
            scale,
            written: 0,
            most: most_bytes,
        };
        let outside = Place {
            index: scale,
            inside_a_scaled_repeat: false,
        };
        let mut parts = Vec::new();
        for part in &self.parts {
            let copies = part.times.at(scale, outside);
            for index in 0..copies {
                let place = if part.times.is_scaled() {
                    Place {
                        index,
                        inside_a_scaled_repeat: true,
                    }
                } else {
                    outside
                };
                let mut name = Vec::new();
                writer.write(&part.name, place, &mut name)?;
                let mut contents = Vec::new();
                writer.write(&part.contents, place, &mut contents)?;
                parts.push(FilePart { name, contents });
                writer.count(1)?;
            }
        }
        Ok(Built {
            parts,
            written: writer.written,
        })
    }

    pub fn written_plainly(&self, scale: u32, most_bytes: usize) -> Result<Vec<u8>, TooLarge> {
        let mut plain = self.clone();
        for list in plain.piece_lists() {
            leave_uncoded(list);
        }
        Ok(plain
            .built(scale, most_bytes)?
            .parts
            .into_iter()
            .flat_map(|part| [part.name, part.contents].concat())
            .collect())
    }

    #[must_use]
    pub fn grows(&self) -> bool {
        self.parts.iter().any(|part| {
            part.times.is_scaled() || holds_a_scale(&part.name) || holds_a_scale(&part.contents)
        })
    }

    pub fn piece_lists(&mut self) -> Vec<&mut Vec<Piece>> {
        self.parts
            .iter_mut()
            .flat_map(|part| [&mut part.name, &mut part.contents])
            .collect()
    }
}

fn leave_uncoded(list: &mut Vec<Piece>) {
    let coded = std::mem::take(list);
    for mut piece in coded {
        match &mut piece {
            Piece::Literal(_) | Piece::Number(_) => {}
            Piece::Repeated { body, .. } => leave_uncoded(body),
            Piece::Nested {
                open, core, close, ..
            } => {
                leave_uncoded(open);
                leave_uncoded(core);
                leave_uncoded(close);
            }
            Piece::Coded { body, .. } => {
                leave_uncoded(body);
                list.append(body);
                continue;
            }
        }
        list.push(piece);
    }
}

fn holds_a_scale(pieces: &[Piece]) -> bool {
    pieces.iter().any(|piece| match piece {
        Piece::Literal(_) | Piece::Number(_) => false,
        Piece::Repeated { body, times } => times.is_scaled() || holds_a_scale(body),
        Piece::Nested {
            open,
            core,
            close,
            times,
        } => {
            times.is_scaled() || holds_a_scale(open) || holds_a_scale(core) || holds_a_scale(close)
        }
        Piece::Coded { body, .. } => holds_a_scale(body),
    })
}

impl Writer {
    fn count(&mut self, bytes: usize) -> Result<(), TooLarge> {
        self.written = self.written.saturating_add(bytes);
        if self.written > self.most {
            Err(TooLarge)
        } else {
            Ok(())
        }
    }

    fn write(
        &mut self,
        pieces: &[Piece],
        place: Place,
        into: &mut Vec<u8>,
    ) -> Result<(), TooLarge> {
        for piece in pieces {
            match piece {
                Piece::Literal(bytes) => {
                    self.count(bytes.len())?;
                    into.extend_from_slice(bytes);
                }
                Piece::Number(numbering) => {
                    let before = into.len();
                    numbering.write(place.index, into);
                    self.count(into.len().saturating_sub(before))?;
                }
                Piece::Repeated { body, times } => self.repeat(body, *times, place, into)?,
                Piece::Nested {
                    open,
                    core,
                    close,
                    times,
                } => {
                    self.repeat(open, *times, place, into)?;
                    self.write(core, place, into)?;
                    self.repeat(close, *times, place, into)?;
                }
                Piece::Coded { code, body } => {
                    let mut plain = Vec::new();
                    self.write(body, place, &mut plain)?;
                    into.extend_from_slice(&code.coded(&plain));
                }
            }
        }
        Ok(())
    }

    fn repeat(
        &mut self,
        body: &[Piece],
        times: Times,
        place: Place,
        into: &mut Vec<u8>,
    ) -> Result<(), TooLarge> {
        for index in 0..times.at(self.scale, place) {
            let inside = Place {
                index,
                inside_a_scaled_repeat: place.inside_a_scaled_repeat || times.is_scaled(),
            };
            self.count(1)?;
            self.write(body, inside, into)?;
        }
        Ok(())
    }
}

impl Numbering {
    fn write(self, index: u32, into: &mut Vec<u8>) {
        let value = self.first.wrapping_add(index.wrapping_mul(self.step));
        match self.written_as {
            NumberForm::Decimal => into.extend_from_slice(value.to_string().as_bytes()),
            NumberForm::Hexadecimal { digits } => {
                into.extend_from_slice(
                    format!("{value:0width$x}", width = usize::from(digits)).as_bytes(),
                );
            }
            NumberForm::Letters => write_letters(value, into),
            NumberForm::LittleEndian { bytes } => {
                into.extend(value.to_le_bytes().into_iter().take(usize::from(bytes)));
            }
            NumberForm::BigEndian { bytes } => {
                let skipped = size_of::<u32>().saturating_sub(usize::from(bytes));
                into.extend(value.to_be_bytes().into_iter().skip(skipped));
            }
        }
    }
}

fn write_letters(value: u32, into: &mut Vec<u8>) {
    let mut left = u64::from(value);
    loop {
        let letter = u8::try_from(left.checked_rem(26).unwrap_or(0)).unwrap_or(0);
        into.push(b'a'.saturating_add(letter));
        left = left.checked_div(26).unwrap_or(0);
        if left == 0 {
            return;
        }
        left = left.saturating_sub(1);
    }
}

impl Code {
    #[must_use]
    pub fn coded(self, plain: &[u8]) -> Vec<u8> {
        let level = Compression::default();
        match self {
            Self::Zlib => {
                let mut encoder = ZlibEncoder::new(Vec::new(), level);
                encoder
                    .write_all(plain)
                    .and_then(|()| encoder.finish())
                    .unwrap_or_default()
            }
            Self::Deflate => {
                let mut encoder = DeflateEncoder::new(Vec::new(), level);
                encoder
                    .write_all(plain)
                    .and_then(|()| encoder.finish())
                    .unwrap_or_default()
            }
            Self::Gzip => {
                let mut encoder = GzEncoder::new(Vec::new(), level);
                encoder
                    .write_all(plain)
                    .and_then(|()| encoder.finish())
                    .unwrap_or_default()
            }
            Self::Bzip2 => bzip2_file(plain),
            Self::Xz => compressed_xz_file(plain, Check::Crc32).unwrap_or_default(),
            Self::Base64Lines => {
                let mut lines = Vec::new();
                for line in Base64::encode_string(plain).as_bytes().chunks(BASE64_LINE) {
                    lines.extend_from_slice(line);
                    lines.extend_from_slice(b"\r\n");
                }
                lines
            }
            Self::VbaChunks => compressed(plain),
        }
    }
}
