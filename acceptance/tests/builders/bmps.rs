#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::unwrap_used
)]

const FILE_HEADER_LENGTH: u32 = 14;
const CORE_HEADER: u32 = 12;
pub const INFO_HEADER: u32 = 40;
pub const V2_HEADER: u32 = 52;
pub const V3_HEADER: u32 = 56;
pub const V4_HEADER: u32 = 108;
pub const V5_HEADER: u32 = 124;

pub const UNCOMPRESSED: u32 = 0;
pub const RLE8: u32 = 1;
pub const RLE4: u32 = 2;
pub const BITFIELDS: u32 = 3;
pub const JPEG_INSIDE: u32 = 4;
pub const PNG_INSIDE: u32 = 5;
pub const ALPHA_BITFIELDS: u32 = 6;

#[derive(Clone, Copy)]
pub struct Masks {
    pub red: u32,
    pub green: u32,
    pub blue: u32,
    pub alpha: u32,
}

pub const MASKS_565: Masks = Masks {
    red: 0xf800,
    green: 0x07e0,
    blue: 0x001f,
    alpha: 0,
};
pub const MASKS_555: Masks = Masks {
    red: 0x7c00,
    green: 0x03e0,
    blue: 0x001f,
    alpha: 0,
};
pub const MASKS_8888: Masks = Masks {
    red: 0x00ff_0000,
    green: 0x0000_ff00,
    blue: 0x0000_00ff,
    alpha: 0xff00_0000,
};

#[derive(Clone)]
pub struct Bmp {
    pub header: u32,
    pub width: i32,
    pub height: i32,
    pub bits: u16,
    pub compression: u32,
    pub masks: Option<Masks>,
    pub palette: Vec<[u8; 3]>,
    pub colours_used: u32,
    pub pixel_data: Vec<u8>,
}

impl Bmp {
    pub fn encoded(&self) -> Vec<u8> {
        let mut dib = Vec::new();
        if self.header == CORE_HEADER {
            dib.extend((self.width as u16).to_le_bytes());
            dib.extend((self.height as u16).to_le_bytes());
            dib.extend(1_u16.to_le_bytes());
            dib.extend(self.bits.to_le_bytes());
        } else {
            dib.extend(self.width.to_le_bytes());
            dib.extend(self.height.to_le_bytes());
            dib.extend(1_u16.to_le_bytes());
            dib.extend(self.bits.to_le_bytes());
            dib.extend(self.compression.to_le_bytes());
            dib.extend((self.pixel_data.len() as u32).to_le_bytes());
            dib.extend(2835_u32.to_le_bytes());
            dib.extend(2835_u32.to_le_bytes());
            dib.extend(self.colours_used.to_le_bytes());
            dib.extend(0_u32.to_le_bytes());
            let masks = self.masks.unwrap_or(Masks {
                red: 0,
                green: 0,
                blue: 0,
                alpha: 0,
            });
            if self.header >= V2_HEADER {
                dib.extend(masks.red.to_le_bytes());
                dib.extend(masks.green.to_le_bytes());
                dib.extend(masks.blue.to_le_bytes());
            }
            if self.header >= V3_HEADER {
                dib.extend(masks.alpha.to_le_bytes());
            }
            dib.resize(self.header as usize - 4, 0);
        }
        let mut after_header = Vec::new();
        if self.header == INFO_HEADER
            && let Some(masks) = self.masks
        {
            after_header.extend(masks.red.to_le_bytes());
            after_header.extend(masks.green.to_le_bytes());
            after_header.extend(masks.blue.to_le_bytes());
            if self.compression == ALPHA_BITFIELDS {
                after_header.extend(masks.alpha.to_le_bytes());
            }
        }
        for [red, green, blue] in &self.palette {
            after_header.extend([*blue, *green, *red]);
            if self.header != CORE_HEADER {
                after_header.push(0);
            }
        }
        let offset = FILE_HEADER_LENGTH + self.header + after_header.len() as u32;
        let total = offset + self.pixel_data.len() as u32;
        let mut out = Vec::new();
        out.extend(b"BM");
        out.extend(total.to_le_bytes());
        out.extend([0, 0, 0, 0]);
        out.extend(offset.to_le_bytes());
        out.extend(self.header.to_le_bytes());
        out.extend(dib);
        out.extend(after_header);
        out.extend(&self.pixel_data);
        out
    }

    pub fn with_pixel_data(mut self, pixel_data: Vec<u8>) -> Self {
        self.pixel_data = pixel_data;
        self
    }

    pub fn top_down(mut self) -> Self {
        self.height = -self.height;
        self.pixel_data = rows_reversed(&self.pixel_data, self.height.unsigned_abs());
        self
    }
}

fn rows_reversed(pixel_data: &[u8], rows: u32) -> Vec<u8> {
    if rows == 0 {
        return pixel_data.to_vec();
    }
    let stride = pixel_data.len() / rows as usize;
    pixel_data
        .chunks(stride.max(1))
        .rev()
        .flatten()
        .copied()
        .collect()
}

pub fn pattern_rgb(width: u32, height: u32, x: u32, y: u32) -> [u8; 3] {
    let red = 127.5 + 127.5 * (f64::from(x) / f64::from(width.max(1)) * 6.0).sin();
    let green = 127.5 + 127.5 * (f64::from(y) / f64::from(height.max(1)) * 5.0).cos();
    [red as u8, green as u8, ((x * 7 + y * 13) % 256) as u8]
}

fn stride(width: u32, bits: u16) -> usize {
    (width as usize * usize::from(bits)).div_ceil(32) * 4
}

fn rows_bottom_up(width: u32, height: u32, bits: u16, row: impl Fn(u32) -> Vec<u8>) -> Vec<u8> {
    let stride = stride(width, bits);
    let mut out = Vec::new();
    for y in (0..height).rev() {
        let mut bytes = row(y);
        bytes.resize(stride, 0);
        out.extend(bytes);
    }
    out
}

pub fn palette_of(entries: usize) -> Vec<[u8; 3]> {
    (0..entries)
        .map(|index| {
            let i = index as u32;
            [
                ((i * 37 + 11) % 256) as u8,
                ((i * 91 + 3) % 256) as u8,
                ((i * 151 + 70) % 256) as u8,
            ]
        })
        .collect()
}

pub fn palette_index(width: u32, height: u32, x: u32, y: u32, entries: u32) -> u32 {
    let [red, green, blue] = pattern_rgb(width, height, x, y);
    (u32::from(red) / 3 + u32::from(green) / 5 + u32::from(blue) / 7) % entries
}

fn packed_indices(width: u32, bits: u16, index: impl Fn(u32) -> u32) -> Vec<u8> {
    let per_byte = 8 / u32::from(bits);
    let mut out = vec![0_u8; (width as usize * usize::from(bits)).div_ceil(8)];
    for x in 0..width {
        let shift = 8 - u32::from(bits) * (x % per_byte + 1);
        out[(x / per_byte) as usize] |= (index(x) << shift) as u8;
    }
    out
}

pub fn paletted(header: u32, width: u32, height: u32, bits: u16) -> Bmp {
    let entries = 1_u32 << bits;
    let pixel_data = rows_bottom_up(width, height, bits, |y| {
        packed_indices(width, bits, |x| palette_index(width, height, x, y, entries))
    });
    Bmp {
        header,
        width: width as i32,
        height: height as i32,
        bits,
        compression: UNCOMPRESSED,
        masks: None,
        palette: palette_of(entries as usize),
        colours_used: 0,
        pixel_data,
    }
}

pub fn true_colour(header: u32, width: u32, height: u32, bits: u16) -> Bmp {
    let pixel_data = rows_bottom_up(width, height, bits, |y| {
        (0..width)
            .flat_map(|x| {
                let [red, green, blue] = pattern_rgb(width, height, x, y);
                match bits {
                    24 => vec![blue, green, red],
                    32 => vec![blue, green, red, ((x * 3 + y) % 256) as u8],
                    16 => {
                        let value = (u16::from(red >> 3) << 10)
                            | (u16::from(green >> 3) << 5)
                            | u16::from(blue >> 3);
                        value.to_le_bytes().to_vec()
                    }
                    _ => panic!("no true-colour layout of {bits} bits"),
                }
            })
            .collect()
    });
    Bmp {
        header,
        width: width as i32,
        height: height as i32,
        bits,
        compression: UNCOMPRESSED,
        masks: None,
        palette: Vec::new(),
        colours_used: 0,
        pixel_data,
    }
}

pub fn bitfields(header: u32, width: u32, height: u32, bits: u16, masks: Masks) -> Bmp {
    let place = |level: u8, mask: u32| -> u32 {
        if mask == 0 {
            return 0;
        }
        let shift = mask.trailing_zeros();
        let width = (mask >> shift).count_ones();
        let value = if width >= 8 {
            u32::from(level) << (width - 8)
        } else {
            u32::from(level) >> (8 - width)
        };
        (value << shift) & mask
    };
    let pixel_data = rows_bottom_up(width, height, bits, |y| {
        (0..width)
            .flat_map(|x| {
                let [red, green, blue] = pattern_rgb(width, height, x, y);
                let alpha = ((x * 5 + y * 3) % 256) as u8;
                let value = place(red, masks.red)
                    | place(green, masks.green)
                    | place(blue, masks.blue)
                    | place(alpha, masks.alpha);
                value.to_le_bytes()[..usize::from(bits / 8)].to_vec()
            })
            .collect()
    });
    Bmp {
        header,
        width: width as i32,
        height: height as i32,
        bits,
        compression: BITFIELDS,
        masks: Some(masks),
        palette: Vec::new(),
        colours_used: 0,
        pixel_data,
    }
}

pub enum RleOp {
    Run(u8, u8),
    Absolute(Vec<u8>),
    EndOfLine,
    EndOfBitmap,
    Delta(u8, u8),
}

pub fn rle_stream(ops: &[RleOp], four_bit: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for op in ops {
        match op {
            RleOp::Run(count, value) => out.extend([*count, *value]),
            RleOp::EndOfLine => out.extend([0, 0]),
            RleOp::EndOfBitmap => out.extend([0, 1]),
            RleOp::Delta(right, down) => out.extend([0, 2, *right, *down]),
            RleOp::Absolute(indices) => {
                out.extend([0, indices.len() as u8]);
                let bytes: Vec<u8> = if four_bit {
                    indices
                        .chunks(2)
                        .map(|pair| (pair[0] << 4) | pair.get(1).copied().unwrap_or(0))
                        .collect()
                } else {
                    indices.clone()
                };
                let padded = bytes.len().div_ceil(2) * 2;
                out.extend(&bytes);
                out.resize(out.len() + padded - bytes.len(), 0);
            }
        }
    }
    out
}

pub fn rle_encoded_rows(width: u32, height: u32, four_bit: bool) -> Vec<RleOp> {
    let entries = if four_bit { 16 } else { 256 };
    let mut ops = Vec::new();
    for y in (0..height).rev() {
        let indices: Vec<u8> = (0..width)
            .map(|x| palette_index(width, height, x, y, entries) as u8)
            .collect();
        let mut x = 0;
        while x < indices.len() {
            let mut run = 1;
            while x + run < indices.len() && indices[x + run] == indices[x] && run < 255 {
                run += 1;
            }
            if run >= 3 || indices.len() - x < 3 {
                let value = if four_bit {
                    (indices[x] << 4) | indices[x]
                } else {
                    indices[x]
                };
                ops.push(RleOp::Run(run as u8, value));
                x += run;
            } else {
                let starts_a_run = |at: usize| {
                    at + 2 < indices.len()
                        && indices[at] == indices[at + 1]
                        && indices[at] == indices[at + 2]
                };
                let mut end = x;
                while end < indices.len() && end - x < 255 && !(end > x && starts_a_run(end)) {
                    end += 1;
                }
                let end = end.max(x + 3).min(indices.len());
                ops.push(RleOp::Absolute(indices[x..end].to_vec()));
                x = end;
            }
        }
        ops.push(RleOp::EndOfLine);
    }
    ops.push(RleOp::EndOfBitmap);
    ops
}

pub fn run_length(width: u32, height: u32, four_bit: bool, ops: &[RleOp]) -> Bmp {
    let bits = if four_bit { 4 } else { 8 };
    Bmp {
        header: INFO_HEADER,
        width: width as i32,
        height: height as i32,
        bits,
        compression: if four_bit { RLE4 } else { RLE8 },
        masks: None,
        palette: palette_of(1 << bits),
        colours_used: 0,
        pixel_data: rle_stream(ops, four_bit),
    }
}

pub fn run_length_pattern(width: u32, height: u32, four_bit: bool) -> Bmp {
    run_length(
        width,
        height,
        four_bit,
        &rle_encoded_rows(width, height, four_bit),
    )
}

fn with_word(mut bmp: Vec<u8>, at: usize, word: &[u8]) -> Vec<u8> {
    bmp[at..at + word.len()].copy_from_slice(word);
    bmp
}

fn cut(bmp: &[u8], length: usize) -> Vec<u8> {
    bmp[..length].to_vec()
}

fn headers_declaring(header: u32, width: i32, height: i32, bits: u16, compression: u32) -> Vec<u8> {
    Bmp {
        header,
        width,
        height,
        bits,
        compression,
        masks: None,
        palette: Vec::new(),
        colours_used: 0,
        pixel_data: Vec::new(),
    }
    .encoded()
}

pub fn bmp_fixtures() -> std::collections::BTreeMap<&'static str, Vec<u8>> {
    let rgb24 = true_colour(INFO_HEADER, 96, 64, 24).encoded();
    let pal8 = paletted(INFO_HEADER, 96, 64, 8);
    let rle8 = run_length_pattern(96, 64, false).encoded();
    let masks_888 = Masks {
        alpha: 0,
        ..MASKS_8888
    };
    let wide_masks = Masks {
        red: 0x3ff0_0000,
        green: 0x000f_fc00,
        blue: 0x0000_03ff,
        alpha: 0,
    };
    let few_colours = Bmp {
        colours_used: 100,
        palette: palette_of(100),
        ..pal8.clone()
    };
    [
        (
            "bmp-pal1-96x64.bmp",
            paletted(INFO_HEADER, 96, 64, 1).encoded(),
        ),
        (
            "bmp-pal2-96x64.bmp",
            paletted(INFO_HEADER, 96, 64, 2).encoded(),
        ),
        (
            "bmp-pal4-96x64.bmp",
            paletted(INFO_HEADER, 96, 64, 4).encoded(),
        ),
        ("bmp-pal8-96x64.bmp", pal8.encoded()),
        (
            "bmp-pal1-odd-37x23.bmp",
            paletted(INFO_HEADER, 37, 23, 1).encoded(),
        ),
        (
            "bmp-pal4-odd-37x23.bmp",
            paletted(INFO_HEADER, 37, 23, 4).encoded(),
        ),
        (
            "bmp-core-pal1-96x64.bmp",
            paletted(CORE_HEADER, 96, 64, 1).encoded(),
        ),
        (
            "bmp-core-pal4-96x64.bmp",
            paletted(CORE_HEADER, 96, 64, 4).encoded(),
        ),
        (
            "bmp-core-pal8-96x64.bmp",
            paletted(CORE_HEADER, 96, 64, 8).encoded(),
        ),
        (
            "bmp-core-rgb24-96x64.bmp",
            true_colour(CORE_HEADER, 96, 64, 24).encoded(),
        ),
        (
            "bmp-rgb16-96x64.bmp",
            true_colour(INFO_HEADER, 96, 64, 16).encoded(),
        ),
        (
            "bmp-rgb16-odd-37x23.bmp",
            true_colour(INFO_HEADER, 37, 23, 16).encoded(),
        ),
        ("bmp-rgb24-96x64.bmp", rgb24.clone()),
        (
            "bmp-rgb24-odd-37x23.bmp",
            true_colour(INFO_HEADER, 37, 23, 24).encoded(),
        ),
        (
            "bmp-rgb24-1000x700.bmp",
            true_colour(INFO_HEADER, 1000, 700, 24).encoded(),
        ),
        (
            "bmp-rgb24-32x32.bmp",
            true_colour(INFO_HEADER, 32, 32, 24).encoded(),
        ),
        (
            "bmp-rgb24-7x5.bmp",
            true_colour(INFO_HEADER, 7, 5, 24).encoded(),
        ),
        (
            "bmp-rgb24-1x1.bmp",
            true_colour(INFO_HEADER, 1, 1, 24).encoded(),
        ),
        (
            "bmp-rgb24-1x200.bmp",
            true_colour(INFO_HEADER, 1, 200, 24).encoded(),
        ),
        (
            "bmp-rgb24-200x1.bmp",
            true_colour(INFO_HEADER, 200, 1, 24).encoded(),
        ),
        (
            "bmp-rgb32-96x64.bmp",
            true_colour(INFO_HEADER, 96, 64, 32).encoded(),
        ),
        (
            "bmp-v2-rgb24-96x64.bmp",
            true_colour(V2_HEADER, 96, 64, 24).encoded(),
        ),
        (
            "bmp-v3-rgb24-96x64.bmp",
            true_colour(V3_HEADER, 96, 64, 24).encoded(),
        ),
        (
            "bmp-v4-pal8-96x64.bmp",
            paletted(V4_HEADER, 96, 64, 8).encoded(),
        ),
        (
            "bmp-v5-rgb24-96x64.bmp",
            true_colour(V5_HEADER, 96, 64, 24).encoded(),
        ),
        (
            "bmp-bf16-565-96x64.bmp",
            bitfields(INFO_HEADER, 96, 64, 16, MASKS_565).encoded(),
        ),
        (
            "bmp-bf16-555-v3-37x23.bmp",
            bitfields(V3_HEADER, 37, 23, 16, MASKS_555).encoded(),
        ),
        (
            "bmp-bf32-888-96x64.bmp",
            bitfields(INFO_HEADER, 96, 64, 32, masks_888).encoded(),
        ),
        (
            "bmp-bf32-8888-v5-96x64.bmp",
            bitfields(V5_HEADER, 96, 64, 32, MASKS_8888).encoded(),
        ),
        (
            "bmp-bf32-10-10-10-v2-96x64.bmp",
            bitfields(V2_HEADER, 96, 64, 32, wide_masks).encoded(),
        ),
        (
            "bmp-top-down-rgb24-96x64.bmp",
            true_colour(INFO_HEADER, 96, 64, 24).top_down().encoded(),
        ),
        (
            "bmp-top-down-pal8-96x64.bmp",
            pal8.clone().top_down().encoded(),
        ),
        (
            "bmp-top-down-bf32-96x64.bmp",
            bitfields(V5_HEADER, 96, 64, 32, MASKS_8888)
                .top_down()
                .encoded(),
        ),
        ("bmp-rle8-96x64.bmp", rle8.clone()),
        (
            "bmp-rle4-96x64.bmp",
            run_length_pattern(96, 64, true).encoded(),
        ),
        (
            "bmp-rle8-odd-37x23.bmp",
            run_length_pattern(37, 23, false).encoded(),
        ),
        (
            "bmp-rle4-odd-37x23.bmp",
            run_length_pattern(37, 23, true).encoded(),
        ),
        (
            "bmp-rle8-delta-6x4.bmp",
            run_length(
                6,
                4,
                false,
                &[
                    RleOp::Run(2, 9),
                    RleOp::Delta(1, 1),
                    RleOp::Run(3, 200),
                    RleOp::EndOfLine,
                    RleOp::Absolute(vec![1, 50, 99, 150, 7]),
                    RleOp::EndOfBitmap,
                ],
            )
            .encoded(),
        ),
        (
            "bmp-rle8-run-past-row-6x4.bmp",
            run_length(
                6,
                4,
                false,
                &[
                    RleOp::Run(9, 30),
                    RleOp::EndOfLine,
                    RleOp::Run(6, 180),
                    RleOp::EndOfBitmap,
                ],
            )
            .encoded(),
        ),
        (
            "bmp-rle8-run-past-row-then-delta-6x4.bmp",
            run_length(
                6,
                4,
                false,
                &[RleOp::Run(9, 30), RleOp::Delta(0, 1), RleOp::EndOfBitmap],
            )
            .encoded(),
        ),
        (
            "bmp-rle4-run-past-row-6x4.bmp",
            run_length(6, 4, true, &[RleOp::Run(7, 0x3c), RleOp::EndOfBitmap]).encoded(),
        ),
        (
            "bmp-rle4-absolute-odd-6x4.bmp",
            run_length(
                6,
                4,
                true,
                &[
                    RleOp::Absolute(vec![1, 2, 3, 4, 5]),
                    RleOp::EndOfLine,
                    RleOp::Absolute(vec![15, 14, 13]),
                    RleOp::EndOfBitmap,
                ],
            )
            .encoded(),
        ),
        (
            "bmp-rle8-end-of-bitmap-early-96x64.bmp",
            run_length(96, 64, false, &[RleOp::Run(40, 17), RleOp::EndOfBitmap]).encoded(),
        ),
        (
            "bmp-rle8-ends-at-the-top-row-6x2.bmp",
            run_length(
                6,
                2,
                false,
                &[
                    RleOp::Run(6, 40),
                    RleOp::EndOfLine,
                    RleOp::Run(6, 220),
                    RleOp::EndOfLine,
                ],
            )
            .encoded(),
        ),
        (
            "bmp-rle8-delta-off-top-6x4.bmp",
            run_length(6, 4, false, &[RleOp::Delta(0, 4), RleOp::EndOfBitmap]).encoded(),
        ),
        (
            "bmp-rle8-delta-off-right-6x4.bmp",
            run_length(
                6,
                4,
                false,
                &[RleOp::Run(3, 1), RleOp::Delta(4, 0), RleOp::EndOfBitmap],
            )
            .encoded(),
        ),
        ("bmp-rle8-cut-96x64.bmp", cut(&rle8, rle8.len() / 2)),
        (
            "bmp-rle8-without-an-end-96x64.bmp",
            cut(&rle8, rle8.len() - 2),
        ),
        (
            "bmp-rgb24-cut-in-half-96x64.bmp",
            cut(&rgb24, rgb24.len() / 2),
        ),
        ("bmp-rgb24-without-the-last-padding-37x23.bmp", {
            let odd = true_colour(INFO_HEADER, 37, 23, 24).encoded();
            cut(&odd, odd.len() - 1)
        }),
        (
            "bmp-rgb24-appended-96x64.bmp",
            [&rgb24[..], &[0xaa; 300]].concat(),
        ),
        ("bmp-palette-cut-96x64.bmp", cut(&pal8.encoded(), 54 + 500)),
        ("bmp-header-cut.bmp", cut(&rgb24, 30)),
        ("bmp-few-colours-96x64.bmp", few_colours.encoded()),
        (
            "bmp-colours-over-the-bits-96x64.bmp",
            with_word(pal8.encoded(), 46, &257_u32.to_le_bytes()),
        ),
        (
            "bmp-pixels-at-offset-zero-96x64.bmp",
            with_word(rgb24.clone(), 10, &0_u32.to_le_bytes()),
        ),
        (
            "bmp-pixels-past-the-end-96x64.bmp",
            with_word(rgb24.clone(), 10, &0x00ff_ffff_u32.to_le_bytes()),
        ),
        (
            "bmp-zero-width.bmp",
            with_word(rgb24.clone(), 18, &0_u32.to_le_bytes()),
        ),
        (
            "bmp-negative-width.bmp",
            with_word(rgb24.clone(), 18, &(-96_i32).to_le_bytes()),
        ),
        (
            "bmp-two-planes.bmp",
            with_word(rgb24.clone(), 26, &2_u16.to_le_bytes()),
        ),
        (
            "bmp-64-bits.bmp",
            with_word(rgb24.clone(), 28, &64_u16.to_le_bytes()),
        ),
        (
            "bmp-header-16-bytes.bmp",
            with_word(rgb24.clone(), 14, &16_u32.to_le_bytes()),
        ),
        (
            "bmp-header-64-bytes.bmp",
            with_word(rgb24.clone(), 14, &64_u32.to_le_bytes()),
        ),
        (
            "bmp-header-8-bytes.bmp",
            with_word(rgb24.clone(), 14, &8_u32.to_le_bytes()),
        ),
        (
            "bmp-jpeg-compressed.bmp",
            with_word(rgb24.clone(), 30, &JPEG_INSIDE.to_le_bytes()),
        ),
        (
            "bmp-png-compressed.bmp",
            with_word(rgb24.clone(), 30, &PNG_INSIDE.to_le_bytes()),
        ),
        (
            "bmp-cmyk.bmp",
            with_word(rgb24.clone(), 30, &11_u32.to_le_bytes()),
        ),
        (
            "bmp-alpha-bitfields.bmp",
            with_word(
                bitfields(INFO_HEADER, 96, 64, 32, masks_888).encoded(),
                30,
                &ALPHA_BITFIELDS.to_le_bytes(),
            ),
        ),
        (
            "bmp-noncontiguous-mask.bmp",
            with_word(
                bitfields(INFO_HEADER, 96, 64, 16, MASKS_565).encoded(),
                54,
                &0xf00f_u32.to_le_bytes(),
            ),
        ),
        (
            "bmp-noncontiguous-alpha-mask.bmp",
            bitfields(
                V3_HEADER,
                96,
                64,
                16,
                Masks {
                    alpha: 0x8001,
                    ..MASKS_555
                },
            )
            .encoded(),
        ),
        (
            "bmp-missing-blue-mask.bmp",
            bitfields(
                INFO_HEADER,
                96,
                64,
                16,
                Masks {
                    blue: 0,
                    ..MASKS_565
                },
            )
            .encoded(),
        ),
        (
            "bmp-top-down-rle8.bmp",
            Bmp {
                height: -64,
                ..run_length_pattern(96, 64, false)
            }
            .encoded(),
        ),
        (
            "bmp-width-past-65535.bmp",
            headers_declaring(INFO_HEADER, 70_000, 2, 24, UNCOMPRESSED),
        ),
        (
            "bmp-headers-only-at-the-bound.bmp",
            headers_declaring(INFO_HEADER, 65_535, 2_730, 24, UNCOMPRESSED),
        ),
        (
            "bmp-headers-only-past-the-bound.bmp",
            headers_declaring(INFO_HEADER, 65_535, 2_731, 24, UNCOMPRESSED),
        ),
        (
            "bmp-bottom-up-taller-than-65535.bmp",
            headers_declaring(INFO_HEADER, 1, 70_000, 24, UNCOMPRESSED),
        ),
        (
            "bmp-top-down-taller-than-65535.bmp",
            true_colour(INFO_HEADER, 1, 70_000, 24).top_down().encoded(),
        ),
    ]
    .into_iter()
    .collect()
}

pub use super::jpegs::Expected;

pub const STUDY_BMP: &str = "bmp-rgb24-96x64.bmp";
pub const STUDY_BMP_FINGERPRINT: &str = "c2f9d37983298356";

pub const BMP_REFERENCE: [(&str, &str, Expected); 77] = [
    (
        "bmp-bottom-up-taller-than-65535.bmp",
        "7cda9f8e384a6ea9b9c754b13c14e9c2469a79496a8d7c807275047fae513b6c",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "bmp-64-bits.bmp",
        "f58cee1e755d4dd424a8cf483a149312b265fa794b9d4400db9a4f2d18b44f15",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-alpha-bitfields.bmp",
        "6e8d3ddb64b38c9cd5896acb22580abb4e0235cc997567d09dedc7b3b7bed55a",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-bf16-555-v3-37x23.bmp",
        "06d5db61e03d298fbd557f133fdf469485086caa3b528e801a0d8ad2af260a2c",
        Expected::Fingerprint(0xc0c2_9532_e52f_f92b),
    ),
    (
        "bmp-bf16-565-96x64.bmp",
        "7f8db9940619d66421f71de61613d094a2a05172ccdab03c63b7bd3d2e52ee3e",
        Expected::Fingerprint(0xc0f9_d379_c329_8356),
    ),
    (
        "bmp-bf32-10-10-10-v2-96x64.bmp",
        "419a2c333c68c434aa00b719af7d282e46789b6c90e30aeef06534191ed851d1",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-bf32-888-96x64.bmp",
        "708e7d309d28b719d410150f1a8281d2a9da31accd41b0185586a752fbba1f3e",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-bf32-8888-v5-96x64.bmp",
        "5e6c643ea6cb397ebc0e196705df7cd9d9f6e41a808107300c3756a702865949",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-cmyk.bmp",
        "b30bda60effe9353fb3458695e7c24c61c119d7a381cffa39811b17a298cf8f7",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "bmp-colours-over-the-bits-96x64.bmp",
        "a4f19dec0af15155fc263e58fdca3e25334f36fb02eee23949e9a3f104318dcf",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-core-pal1-96x64.bmp",
        "c88552dd32f2be157823e64e91071332ec7a8e4ec88ce710ada344568279fee7",
        Expected::Fingerprint(0xe096_354f_e969_e194),
    ),
    (
        "bmp-core-pal4-96x64.bmp",
        "e215d5734d2ca82a43086b85feaa94e552328f6834dce0011bf58516addb97bd",
        Expected::Fingerprint(0x9696_7969_6d35_05aa),
    ),
    (
        "bmp-core-pal8-96x64.bmp",
        "279ae5bd38cad79736c95c1140235bc4705ad55feb33662b91123b94b1a4e6ae",
        Expected::Fingerprint(0xa6fe_1c98_c686_3d49),
    ),
    (
        "bmp-core-rgb24-96x64.bmp",
        "ff61615c7d56d03ae2efcb56efacfbe161a92eea85198867c573c5a45e2b97b2",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-few-colours-96x64.bmp",
        "432d078d7300dcb2afac7a606a16ec35a2a23aac954b7fe50c9c0a9daa0f3df7",
        Expected::Fingerprint(0xbc26_23e2_70c7_de38),
    ),
    (
        "bmp-header-16-bytes.bmp",
        "d97a041a2b096986265c6eb572d6aee3ec0a6b2ddcf3c6519a29eb5090a8f800",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "bmp-header-64-bytes.bmp",
        "38126f28454fbef83f29553ada242af3830c5414dc89b3d01afe831e474d24ae",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "bmp-header-8-bytes.bmp",
        "1536427d0e5e5db524916720f6a78a80085e8b0442dc0d72ee4cfa799104c200",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-header-cut.bmp",
        "ad12e844d47845d399bf343278d60b91c54aeb6b3996a5addb635acab7697f55",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-headers-only-at-the-bound.bmp",
        "09732ddaf992eddab500142f6fc0cb6983486cb29b2d25c3d9db510ec44daff8",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-headers-only-past-the-bound.bmp",
        "8831405e4aa370eb6706958b8346e37be9893ed2c18e974d8796286623dcb5e7",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "bmp-jpeg-compressed.bmp",
        "a14b0ee3e857f16f0a24088673a5394457c1b2c8c6b0da83b34e2718a6900a5c",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "bmp-missing-blue-mask.bmp",
        "6ded456a9f738a60785c879b353f862885c1620659ad8243bac2b46d15ffd2ec",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-negative-width.bmp",
        "ddd5b932084599180e9f191f8f1de68984d069eb4ad25965a2613a85994aa8df",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-noncontiguous-alpha-mask.bmp",
        "0a2d062cf382636a20392072926421c0fe22a598e5aea0bedeef439fda4b47a3",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-noncontiguous-mask.bmp",
        "bdbd61f5d99203916344415860a606c5e37954a2177a0af0a36a798e6133377e",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-pal1-96x64.bmp",
        "13b15108bb5670ae0383e80927f547c31c1937f4d6c8912e17382b972c3e2adc",
        Expected::Fingerprint(0xe096_354f_e969_e194),
    ),
    (
        "bmp-pal1-odd-37x23.bmp",
        "23df137da16cfe4727ab19b441ea41dce4d41fbf333e4f7f52afd8066d775eaa",
        Expected::Fingerprint(0xf9fe_0000_6969_ff92),
    ),
    (
        "bmp-pal2-96x64.bmp",
        "aa6eb470afbcfa7348bb7f074782c7ef67a72022688e19ff7b8f11a155bf25e6",
        Expected::Fingerprint(0xd790_ba20_7879_5f32),
    ),
    (
        "bmp-pal4-96x64.bmp",
        "4ce10214a860c566d9659010b27e42b2edb66be29241680fbab31b41abda7189",
        Expected::Fingerprint(0x9696_7969_6d35_05aa),
    ),
    (
        "bmp-pal4-odd-37x23.bmp",
        "1b44c605f3b061d9ad3cd435b61f522a98639ac0a56b602104478504c96d3110",
        Expected::Fingerprint(0xe178_0a79_c0ea_793b),
    ),
    (
        "bmp-pal8-96x64.bmp",
        "7d957c048ebd952db0d1ba149237370fa555a036bbafcc9164a7e1de8f046c03",
        Expected::Fingerprint(0xa6fe_1c98_c686_3d49),
    ),
    (
        "bmp-palette-cut-96x64.bmp",
        "cd341b481d0ae5773ca0978b9b98e74670ad98734334b3b94ad57b7437459f1b",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-pixels-at-offset-zero-96x64.bmp",
        "92b22a1396b2895505790a22a870bc4df44459beff1190bbe0358033500d00a8",
        Expected::Fingerprint(0xc3c6_bc76_8c76_8c29),
    ),
    (
        "bmp-pixels-past-the-end-96x64.bmp",
        "62ccdf91e13568d5f53cf7fe123b381c4a5d0a6095bc51fc1ad9cdfe0905b903",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-png-compressed.bmp",
        "0902128ac2d6f3512fa061b6a6aaf738652186b687e1966929d98e23633f2b8b",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "bmp-rgb16-96x64.bmp",
        "b2db180fdae4e146b6980029a26fe9bd04d8c5f20ce42adabc5b10c83403de1a",
        Expected::Fingerprint(0xc0f9_d379_c329_8356),
    ),
    (
        "bmp-rgb16-odd-37x23.bmp",
        "4583cadce688b07b95a3e7fd1a35e1ee12eff58d29cb3cbd3c00124df1d863ae",
        Expected::Fingerprint(0xc0c2_9532_e52f_f92b),
    ),
    (
        "bmp-rgb24-1000x700.bmp",
        "67cedfc3234570d118fcddb972a9e6c68c194472b0cf2495b02f20d3ef283b35",
        Expected::Fingerprint(0xc0ff_ea75_c400_d54d),
    ),
    (
        "bmp-rgb24-1x1.bmp",
        "d91a45e8e8e88c544a54fc4c4910ccd7bdb5b8909ef1a27398cba5c2c287ebae",
        Expected::Fingerprint(0x8000_0000_0000_0000),
    ),
    (
        "bmp-rgb24-1x200.bmp",
        "3e0edb48e1699e972d39e80ddd09703a911efc26ab654e9132c497e97871df62",
        Expected::Fingerprint(0x8080_8000_8000_8000),
    ),
    (
        "bmp-rgb24-200x1.bmp",
        "1415eade631e0b647cbdf9eeb948069eba966d52db320944bf0b985527f17f7d",
        Expected::Fingerprint(0xc000_0000_0000_0000),
    ),
    (
        "bmp-rgb24-32x32.bmp",
        "2bc4c82da463e9449c634004dc1459266ce117e32dfd143ed245e323cf62061b",
        Expected::Fingerprint(0xc0b5_8537_ea62_ad5a),
    ),
    (
        "bmp-rgb24-7x5.bmp",
        "169e84095f7150eeaf64220585da038566545677ec69f7dbb15a59d6c00bd254",
        Expected::Fingerprint(0xc39f_bc41_9644_69ec),
    ),
    (
        "bmp-rgb24-96x64.bmp",
        "24505f85e6e32424fc00a83194727a0c958673a66f3b1aad3301a5ce983693db",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-rgb24-appended-96x64.bmp",
        "e67ffcdd4a2395c75f8a72b8ffe9ab84f9c680277851476f4476612c0c49c0c6",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-rgb24-cut-in-half-96x64.bmp",
        "c7d44d0fefb3ae6e022533f70e214788486502d08c4c084f1a9443583c337bb5",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-rgb24-odd-37x23.bmp",
        "cf56196d2affba6812a940cf4df0d44b093781a2e42b9603394e9005bc8cdf3a",
        Expected::Fingerprint(0xc0c2_9533_a52f_f92b),
    ),
    (
        "bmp-rgb24-without-the-last-padding-37x23.bmp",
        "9497b8a85460740b3665576bd004acd420c811aca5a4f549e7a777cd5bb15311",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-rgb32-96x64.bmp",
        "bac8e0363e43bce8db25446f1426537eb3f2deabed0fe2d24422637cda7be582",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-rle4-96x64.bmp",
        "c69b4b0223edc6c7c7af8b9d1d7e7bba53b9334996bcd8550ebd884e47edd8d7",
        Expected::Fingerprint(0x9696_7969_6d35_05aa),
    ),
    (
        "bmp-rle4-absolute-odd-6x4.bmp",
        "0561fbfb7398bcdfd247018aa73c545d6a4e56a2ac88c992380f875e62e9adf6",
        Expected::Fingerprint(0xc62d_b1ce_1a31_6dc6),
    ),
    (
        "bmp-rle4-odd-37x23.bmp",
        "7ec2f04fc55a66e3f0b7cc45f0a9d49059e19eff05b81092d79a9719b38da045",
        Expected::Fingerprint(0xe178_0a79_c0ea_793b),
    ),
    (
        "bmp-rle4-run-past-row-6x4.bmp",
        "d22c2d1a000551b43ef0a2962874a91611dac2ecc852cd7beb08166f665e3cb2",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-rle8-96x64.bmp",
        "f1c2d7689d60ddaed6baff021107dd7fc71f95265ee3b622d9992c402f0577cf",
        Expected::Fingerprint(0xa6fe_1c98_c686_3d49),
    ),
    (
        "bmp-rle8-cut-96x64.bmp",
        "b6a80f55a6cd06fa112b8a7e1e2a252632cf81a0a2d8e8ff8e5861269b509cbf",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-rle8-delta-6x4.bmp",
        "c01af0b66b547748ca6a19961bbf7d8c541415fa716a504515fb0f5131d93463",
        Expected::Fingerprint(0xd346_6c3c_91d2_e3aa),
    ),
    (
        "bmp-rle8-delta-off-right-6x4.bmp",
        "f9a9fce05843c17b9c618b7d10295ca4226b3b872804021fb9092291d8ec1534",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-rle8-delta-off-top-6x4.bmp",
        "d5ff3f205740517c56efd1e730e6639ac137431e46e1c16f7a50293da6edb951",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-rle8-end-of-bitmap-early-96x64.bmp",
        "8f231e19b96475565634c1667efa688978f5e02b8de1126d2b574f8e32c28a95",
        Expected::Fingerprint(0xe718_e718_e718_e718),
    ),
    (
        "bmp-rle8-ends-at-the-top-row-6x2.bmp",
        "2a439cb5ec08cbce6e4ee62143f78ed1420792619cc5dace80e1883466acf91a",
        Expected::Fingerprint(0x8000_0000_0000_0000),
    ),
    (
        "bmp-rle8-odd-37x23.bmp",
        "53e622c71f8568ef95ca556257ab0c07c07b74ff0a7fbc55f074e03c4d1d6d33",
        Expected::Fingerprint(0xc9a8_fd01_fe92_354c),
    ),
    (
        "bmp-rle8-run-past-row-6x4.bmp",
        "f020c34af581ca8e5b7c15614a8bce13b565e2787ae52fe05012a6892ed92916",
        Expected::Fingerprint(0x8000_0080_0000_8080),
    ),
    (
        "bmp-rle8-run-past-row-then-delta-6x4.bmp",
        "21440c5229f0717dd12bd4b584e86c3179183d32a8da0053b68ff659eaf38a6f",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-rle8-without-an-end-96x64.bmp",
        "4dfcc5875ee3c9b4ac957ffdeb04bd48fc3101753ce9c7197e115c0d9ea18523",
        Expected::Fingerprint(0xa6fe_1c98_c686_3d49),
    ),
    (
        "bmp-top-down-bf32-96x64.bmp",
        "19e39a29e52e534856e169feb160a5a2baced9b2adf5481019c7e6ee2b2c40ac",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-top-down-pal8-96x64.bmp",
        "9c829f1ee6f573496fbf2b2531d79bd9ede69fa61f42ff3d273fb61ca7068bdc",
        Expected::Fingerprint(0xa6fe_1c98_c686_3d49),
    ),
    (
        "bmp-top-down-rgb24-96x64.bmp",
        "79f2202267fd221dd6f721f95c5cb91921969294dfc3f890f37825df2afc7b70",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-top-down-rle8.bmp",
        "bed0ed6f9c89399788c5691e884735d5cf2e56cdd40c10781df1840da90b18c7",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-top-down-taller-than-65535.bmp",
        "3a161054db3eb1210a6347f66582ad4eb54661ffce6df4abbe191a94e1c09118",
        Expected::Fingerprint(0x8080_8000_8000_8000),
    ),
    (
        "bmp-two-planes.bmp",
        "70f9ac39818fc7497ac9da0229967e88890d520b6d2c1944a3b20ec052a65a8c",
        Expected::NoFingerprint("damage"),
    ),
    (
        "bmp-v2-rgb24-96x64.bmp",
        "8c040721bc4deb33044a55f8e78b8e44e31296668ccebbac22c80f8fcf026d4d",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-v3-rgb24-96x64.bmp",
        "d76a05135813e2f1c7bb40e3b50305ea734323a9cf115e654a1231347b7140fb",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-v4-pal8-96x64.bmp",
        "d7d52b00d18c7fd399e7868784b5b69fdea698800827e956cd6f97529b474ff7",
        Expected::Fingerprint(0xa6fe_1c98_c686_3d49),
    ),
    (
        "bmp-v5-rgb24-96x64.bmp",
        "4ea55c5ab32829ecfb10f0b55e62cd3f842afc2f769d29b74ec9b70d98730eae",
        Expected::Fingerprint(0xc2f9_d379_8329_8356),
    ),
    (
        "bmp-width-past-65535.bmp",
        "2d2f36b7ed2fd97aa3b004164e4925a5c52f808cba85b8f5d0ac716019b2f27d",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "bmp-zero-width.bmp",
        "c9ee8bc2ddf69da64c4e5919ea0c04128d29c0f12fb012436b670ec94d02fcb8",
        Expected::NoFingerprint("damage"),
    ),
];

pub fn bmp_expected_fingerprints() -> Vec<String> {
    BMP_REFERENCE
        .iter()
        .filter_map(|(_, _, expected)| match expected {
            Expected::Fingerprint(hash) => Some(format!("{hash:016x}")),
            Expected::NoFingerprint(_) => None,
        })
        .collect()
}

pub fn bmp_declaring_a_large_picture() -> Vec<u8> {
    run_length(4_000, 4_000, false, &[RleOp::EndOfBitmap]).encoded()
}

pub fn bmp_of_many_deltas(count: usize) -> Vec<u8> {
    let mut ops: Vec<RleOp> = (0..count).map(|_| RleOp::Delta(0, 0)).collect();
    ops.push(RleOp::EndOfBitmap);
    run_length(6, 4, false, &ops).encoded()
}

pub fn bmp_of_many_literals(rows: u32) -> Vec<u8> {
    let ops: Vec<RleOp> = (0..rows)
        .flat_map(|row| {
            let index = (row % 250) as u8;
            [
                RleOp::Absolute(vec![index, index + 1, index + 2]),
                RleOp::EndOfLine,
            ]
        })
        .collect();
    run_length(3, rows, false, &ops).encoded()
}

pub fn bmp_of_runs_past_a_full_row(count: usize) -> Vec<u8> {
    let mut ops: Vec<RleOp> = (0..count).map(|_| RleOp::Run(255, 1)).collect();
    ops.push(RleOp::EndOfBitmap);
    run_length(1, 1, false, &ops).encoded()
}

pub fn tall_bmp(run_length_coded: bool) -> Vec<u8> {
    if run_length_coded {
        run_length_pattern(64, 20_000, false).encoded()
    } else {
        paletted(INFO_HEADER, 64, 20_000, 8).encoded()
    }
}
