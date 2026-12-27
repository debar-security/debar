#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

pub type Pixel = Vec<u32>;
pub type Rows = Vec<Vec<Pixel>>;

fn pattern(width: u32, height: u32) -> Rows {
    (0..height)
        .map(|y| {
            (0..width)
                .map(|x| {
                    let red = 127.5 + 127.5 * (f64::from(x) / f64::from(width.max(1)) * 6.0).sin();
                    let green =
                        127.5 + 127.5 * (f64::from(y) / f64::from(height.max(1)) * 5.0).cos();
                    vec![red as u32, green as u32, (x * 7 + y * 13) % 256]
                })
                .collect()
        })
        .collect()
}

pub fn crc32(bytes: &[u8]) -> u32 {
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
        low = (low + u32::from(*byte)) % 65521;
        high = (high + low) % 65521;
    }
    (high << 16) | low
}

pub fn chunk(kind: &[u8], data: &[u8]) -> Vec<u8> {
    let mut body = kind.to_vec();
    body.extend_from_slice(data);
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32(&body).to_be_bytes());
    out
}

pub fn stored_zlib(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(65535).collect()
    };
    for (index, block) in blocks.iter().enumerate() {
        out.push(u8::from(index == blocks.len() - 1));
        let length = block.len() as u16;
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(length ^ 0xffff).to_le_bytes());
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

const ADAM7: [(u32, u32, u32, u32); 7] = [
    (8, 0, 8, 0),
    (8, 4, 8, 0),
    (4, 0, 8, 4),
    (4, 2, 4, 0),
    (2, 0, 4, 2),
    (2, 1, 2, 0),
    (1, 0, 2, 1),
];

fn pack_row(pixels: &[&Pixel], depth: u32) -> Vec<u8> {
    if depth >= 8 {
        let mut out = Vec::new();
        for pixel in pixels {
            for sample in *pixel {
                out.extend_from_slice(&sample.to_be_bytes()[(4 - depth / 8) as usize..]);
            }
        }
        return out;
    }
    let samples: Vec<u32> = pixels
        .iter()
        .flat_map(|pixel| pixel.iter().copied())
        .collect();
    samples
        .chunks((8 / depth) as usize)
        .map(|group| {
            group
                .iter()
                .enumerate()
                .fold(0_u8, |byte, (index, sample)| {
                    byte | (*sample << (8 - depth * (index as u32 + 1))) as u8
                })
        })
        .collect()
}

pub fn png(
    width: u32,
    height: u32,
    colour: u8,
    depth: u32,
    rows: &Rows,
    interlaced: bool,
    before_data: &[u8],
) -> Vec<u8> {
    let mut raw = Vec::new();
    if interlaced {
        for (column_step, first_column, row_step, first_row) in ADAM7 {
            let columns: Vec<u32> = (first_column..width)
                .step_by(column_step as usize)
                .collect();
            let lines: Vec<u32> = (first_row..height).step_by(row_step as usize).collect();
            if columns.is_empty() || lines.is_empty() {
                continue;
            }
            for y in lines {
                raw.push(0);
                let pixels: Vec<&Pixel> = columns
                    .iter()
                    .map(|x| &rows[y as usize][*x as usize])
                    .collect();
                raw.extend(pack_row(&pixels, depth));
            }
        }
    } else {
        for row in rows {
            raw.push(0);
            raw.extend(pack_row(&row.iter().collect::<Vec<_>>(), depth));
        }
    }
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[depth as u8, colour, 0, 0, u8::from(interlaced)]);
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(chunk(b"IHDR", &header));
    out.extend_from_slice(before_data);
    out.extend(chunk(b"IDAT", &stored_zlib(&raw)));
    out.extend(chunk(b"IEND", &[]));
    out
}

pub fn lzw(indices: &[u32], min_code_size: u32) -> Vec<u8> {
    let clear = 1 << min_code_size;
    let width = min_code_size + 1;
    let run = (1 << min_code_size) - 2;
    let mut codes = Vec::new();
    for (index, value) in indices.iter().enumerate() {
        if index % run == 0 {
            codes.push(clear);
        }
        codes.push(*value);
    }
    codes.push(clear + 1);
    packed_from_the_lowest_bit(codes.into_iter().map(|code| (code, width)))
}

fn packed_from_the_lowest_bit(codes: impl IntoIterator<Item = (u32, u32)>) -> Vec<u8> {
    let (mut out, mut gathered, mut bits) = (Vec::new(), 0_u64, 0_u32);
    for (code, width) in codes {
        gathered |= u64::from(code) << bits;
        bits += width;
        while bits >= 8 {
            out.push((gathered & 0xff) as u8);
            gathered >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push((gathered & 0xff) as u8);
    }
    out
}

pub fn sub_blocks(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in data.chunks(255) {
        out.push(part.len() as u8);
        out.extend_from_slice(part);
    }
    out.push(0);
    out
}

pub struct GifFrame<'a> {
    pub left: u16,
    pub top: u16,
    pub width: u16,
    pub height: u16,
    pub interlaced: bool,
    rows: &'a [Vec<u32>],
}

pub fn gif_header(version: &[u8], screen: (u16, u16), palette: &[[u8; 3]]) -> (Vec<u8>, u32) {
    let size_bits = (palette.len() - 1).bit_width().max(1);
    let mut out = version.to_vec();
    out.extend_from_slice(&screen.0.to_le_bytes());
    out.extend_from_slice(&screen.1.to_le_bytes());
    out.extend_from_slice(&[0x80 | (size_bits as u8 - 1), 0, 0]);
    for colour in palette {
        out.extend_from_slice(colour);
    }
    (out, size_bits)
}

pub fn gif_frame(out: &mut Vec<u8>, frame: &GifFrame<'_>, min_code_size: u32) {
    out.push(0x2c);
    for value in [frame.left, frame.top, frame.width, frame.height] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.push(if frame.interlaced { 0x40 } else { 0 });
    let height = u32::from(frame.height);
    let order: Vec<u32> = if frame.interlaced {
        [(0, 8), (4, 8), (2, 4), (1, 2)]
            .into_iter()
            .flat_map(|(start, step)| (start..height).step_by(step))
            .collect()
    } else {
        (0..height).collect()
    };
    let indices: Vec<u32> = order
        .iter()
        .flat_map(|y| {
            frame.rows[*y as usize][..usize::from(frame.width)]
                .iter()
                .copied()
        })
        .collect();
    out.push(min_code_size as u8);
    out.extend(sub_blocks(&lzw(&indices, min_code_size)));
    out.push(0x3b);
}

pub fn gif(
    screen: (u16, u16),
    palette: &[[u8; 3]],
    frame: &GifFrame<'_>,
    version: &[u8],
    transparent: Option<u8>,
) -> Vec<u8> {
    let (mut out, size_bits) = gif_header(version, screen, palette);
    if let Some(index) = transparent {
        out.extend_from_slice(&[0x21, 0xf9, 0x04, 1, 0, 0, index, 0]);
    }
    gif_frame(&mut out, frame, size_bits.max(2));
    out
}

fn lzw_with_the_longest_codes(indices: &[u32], min_code_size: u32) -> Vec<u8> {
    let clear = 1 << min_code_size;
    let mut known: Vec<Vec<u32>> = (0..clear + 2).map(|index| vec![index]).collect();
    let mut width = min_code_size + 1;
    let mut codes = vec![(clear, width)];
    let mut rest = indices;
    while !rest.is_empty() {
        let code = (0..known.len())
            .filter(|code| ![clear as usize, clear as usize + 1].contains(code))
            .filter(|code| rest.starts_with(&known[*code]))
            .max_by_key(|code| known[*code].len())
            .unwrap();
        let length = known[code].len();
        codes.push((code as u32, width));
        if known.len() == 1 << width {
            width += 1;
        }
        known.push(rest[..(length + 1).min(rest.len())].to_vec());
        rest = &rest[length..];
    }
    codes.push((clear + 1, width));
    packed_from_the_lowest_bit(codes)
}

pub fn gif_of_two_colour_bands(width: u16, height: u16, interlaced: bool) -> Vec<u8> {
    let (mut out, _) = gif_header(
        b"GIF89a",
        (width, height),
        &[[0, 0, 0], [200, 100, 50], [30, 220, 90], [255, 255, 255]],
    );
    out.push(0x2c);
    for value in [0, 0, width, height] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.push(if interlaced { 0x40 } else { 0 });
    let pixels = u32::from(width) * u32::from(height);
    let indices: Vec<u32> = (0..pixels)
        .map(|at| if at * 3 < pixels * 2 { 1 } else { 2 })
        .collect();
    out.push(2);
    out.extend(sub_blocks(&lzw_with_the_longest_codes(&indices, 2)));
    out.push(0x3b);
    out
}

pub fn grid(width: u32, height: u32, value: impl Fn(u32, u32) -> u32) -> Vec<Vec<u32>> {
    (0..height)
        .map(|y| (0..width).map(|x| value(x, y)).collect())
        .collect()
}

pub fn study_fixtures() -> BTreeMap<&'static str, Vec<u8>> {
    let rgb = pattern(96, 64);
    let mut files = BTreeMap::new();
    files.insert("png-rgb8-96x64.png", png(96, 64, 2, 8, &rgb, false, &[]));
    files.insert(
        "png-rgb8-interlaced-96x64.png",
        png(96, 64, 2, 8, &rgb, true, &[]),
    );
    files.insert(
        "png-rgb8-interlaced-7x5.png",
        png(7, 5, 2, 8, &pattern(7, 5), true, &[]),
    );
    files.insert(
        "png-rgb8-7x5.png",
        png(7, 5, 2, 8, &pattern(7, 5), false, &[]),
    );
    files.insert(
        "png-rgb8-32x32.png",
        png(32, 32, 2, 8, &pattern(32, 32), false, &[]),
    );
    files.insert(
        "png-rgb8-interlaced-32x32.png",
        png(32, 32, 2, 8, &pattern(32, 32), true, &[]),
    );
    let map = |change: &dyn Fn(u32, u32, &Pixel) -> Pixel| -> Rows {
        rgb.iter()
            .enumerate()
            .map(|(y, row)| {
                row.iter()
                    .enumerate()
                    .map(|(x, pixel)| change(x as u32, y as u32, pixel))
                    .collect()
            })
            .collect()
    };
    files.insert(
        "png-grey8-96x64.png",
        png(96, 64, 0, 8, &map(&|_, _, p| vec![p[0]]), false, &[]),
    );
    files.insert(
        "png-grey16-96x64.png",
        png(
            96,
            64,
            0,
            16,
            &map(&|x, _, p| vec![(p[0] * 257 + (x * 97 % 251)).min(65535)]),
            false,
            &[],
        ),
    );
    files.insert(
        "png-rgb16-96x64.png",
        png(
            96,
            64,
            2,
            16,
            &map(&|x, y, p| {
                p.iter()
                    .map(|c| (c * 257 + (x * 31 + y * 17) % 257).min(65535))
                    .collect()
            }),
            false,
            &[],
        ),
    );
    files.insert(
        "png-rgba8-96x64.png",
        png(
            96,
            64,
            6,
            8,
            &map(&|x, y, p| vec![p[0], p[1], p[2], (x * y) % 256]),
            false,
            &[],
        ),
    );
    files.insert(
        "png-grey-alpha16-96x64.png",
        png(
            96,
            64,
            4,
            16,
            &map(&|x, _, p| vec![p[1] * 257, (x * 1000) % 65536]),
            false,
            &[],
        ),
    );
    let palette: Vec<u8> = (0..=255_u8)
        .flat_map(|i| [i, 255 - i, i.wrapping_mul(7)])
        .collect();
    let palette_chunk = chunk(b"PLTE", &palette);
    let indexed: Rows = (0..64)
        .map(|y| (0..96).map(|x| vec![(x * 3 + y * 5) % 256]).collect())
        .collect();
    files.insert(
        "png-palette-96x64.png",
        png(96, 64, 3, 8, &indexed, false, &palette_chunk),
    );
    let mut with_transparency = palette_chunk.clone();
    with_transparency.extend(chunk(b"tRNS", &[0; 16]));
    files.insert(
        "png-palette-trns-96x64.png",
        png(96, 64, 3, 8, &indexed, false, &with_transparency),
    );
    let one_bit: Rows = (0..64)
        .map(|y| (0..96).map(|x| vec![u32::from((x + y) % 3 == 0)]).collect())
        .collect();
    files.insert(
        "png-grey1-96x64.png",
        png(96, 64, 0, 1, &one_bit, false, &[]),
    );
    let mut profile_data = b"profile\x00\x00".to_vec();
    profile_data.extend(stored_zlib(&b"not a real profile".repeat(4)));
    let profile = chunk(b"iCCP", &profile_data);
    files.insert(
        "png-iccp-96x64.png",
        png(96, 64, 2, 8, &rgb, false, &profile),
    );
    files.insert(
        "png-two-iccp-96x64.png",
        png(
            96,
            64,
            2,
            8,
            &rgb,
            false,
            &[profile.clone(), profile].concat(),
        ),
    );
    let good = files["png-rgb8-96x64.png"].clone();
    let idat = good
        .windows(4)
        .position(|window| window == b"IDAT")
        .unwrap();
    let idat_length = u32::from_be_bytes(good[idat - 4..idat].try_into().unwrap()) as usize;
    files.insert(
        "png-truncated-idat-96x64.png",
        good[..idat + 4 + idat_length / 2].to_vec(),
    );
    let end = good
        .windows(4)
        .position(|window| window == b"IEND")
        .unwrap();
    files.insert("png-no-iend-96x64.png", good[..end - 4].to_vec());

    let gif_palette: Vec<[u8; 3]> = (0..=255_u8)
        .map(|i| [i, i.wrapping_mul(3), i.wrapping_mul(7)])
        .collect();
    let gif_rows = grid(96, 64, |x, y| (x * 5 + y * 3) % 256);
    let whole = |interlaced| GifFrame {
        left: 0,
        top: 0,
        width: 96,
        height: 64,
        interlaced,
        rows: &gif_rows,
    };
    files.insert(
        "gif-96x64.gif",
        gif((96, 64), &gif_palette, &whole(false), b"GIF89a", None),
    );
    files.insert(
        "gif-interlaced-96x64.gif",
        gif((96, 64), &gif_palette, &whole(true), b"GIF89a", None),
    );
    files.insert(
        "gif87a-96x64.gif",
        gif((96, 64), &gif_palette, &whole(false), b"GIF87a", None),
    );
    files.insert(
        "gif-transparent-96x64.gif",
        gif((96, 64), &gif_palette, &whole(false), b"GIF89a", Some(5)),
    );
    let small = grid(40, 30, |x, y| (x * 11 + y * 7) % 256);
    let small_frame = |interlaced| GifFrame {
        left: 10,
        top: 7,
        width: 40,
        height: 30,
        interlaced,
        rows: &small,
    };
    files.insert(
        "gif-small-frame-96x64.gif",
        gif((96, 64), &gif_palette, &small_frame(false), b"GIF89a", None),
    );
    files.insert(
        "gif-small-frame-interlaced-96x64.gif",
        gif((96, 64), &gif_palette, &small_frame(true), b"GIF89a", None),
    );
    let past = grid(50, 40, |x, y| (x * 13 + y * 3) % 256);
    let past_frame = GifFrame {
        left: 40,
        top: 30,
        width: 50,
        height: 40,
        interlaced: false,
        rows: &past,
    };
    files.insert(
        "gif-frame-past-screen-64x48.gif",
        gif((64, 48), &gif_palette, &past_frame, b"GIF89a", None),
    );
    let short_palette: Vec<[u8; 3]> = (0..16_u8).map(|i| [i * 16, 255 - i * 16, i * 8]).collect();
    let wide = grid(96, 64, |x, y| (x + y) % 32);
    let (mut outside, _) = gif_header(b"GIF89a", (96, 64), &short_palette);
    gif_frame(
        &mut outside,
        &GifFrame {
            left: 0,
            top: 0,
            width: 96,
            height: 64,
            interlaced: false,
            rows: &wide,
        },
        5,
    );
    files.insert("gif-outside-palette-96x64.gif", outside);
    let whole_gif = files["gif-96x64.gif"].clone();
    files.insert(
        "gif-truncated-96x64.gif",
        whole_gif[..whole_gif.len() * 2 / 3].to_vec(),
    );
    let second = grid(96, 64, |x, y| (x * 17 + y * 29) % 256);
    let second_whole = GifFrame {
        left: 0,
        top: 0,
        width: 96,
        height: 64,
        interlaced: false,
        rows: &second,
    };
    let mut animated = whole_gif[..whole_gif.len() - 1].to_vec();
    animated.extend_from_slice(&[0x21, 0xf9, 0x04, 0x00, 0x0a, 0x00, 0x00, 0x00]);
    gif_frame(&mut animated, &second_whole, 8);
    files.insert("gif-animated-96x64.gif", animated);
    files.insert(
        "gif-second-frame-alone-96x64.gif",
        gif((96, 64), &gif_palette, &second_whole, b"GIF89a", None),
    );
    for (name, width, height, interlaced) in [
        ("gif-codes-over-rows-13x13.gif", 13, 13, false),
        ("gif-codes-over-rows-39x37.gif", 39, 37, false),
        ("gif-codes-over-rows-interlaced-39x37.gif", 39, 37, true),
        ("gif-codes-over-rows-interlaced-50x40.gif", 50, 40, true),
    ] {
        files.insert(name, gif_of_two_colour_bands(width, height, interlaced));
    }
    files.insert("gif-appended-96x64.gif", with_bytes_appended(&whole_gif));
    files.insert(
        "png-appended-96x64.png",
        with_bytes_appended(&files["png-rgb8-96x64.png"]),
    );
    files
}

pub fn with_bytes_appended(picture: &[u8]) -> Vec<u8> {
    [picture, &b"trailing bytes after the picture".repeat(8)].concat()
}

pub const REFERENCE: [(&str, &str, Option<u64>); 35] = [
    (
        "gif-animated-96x64.gif",
        "b80b92fcc5f17eda4a0269220d9cce30a9795a464731c1471e8d57b3b40b4502",
        Some(0xf0a7_0eb8_0155_df55),
    ),
    (
        "gif-appended-96x64.gif",
        "89f024f2e5a3e71e3d8a1cd8859e80aa5ad59967e4de4552a094fc4bb28edbd8",
        Some(0xf0a7_0eb8_0155_df55),
    ),
    (
        "gif-codes-over-rows-13x13.gif",
        "9f49b0708bc428f54cabd68311d117079754da13159a9a943919bcf5cc7ca690",
        Some(0xa45b_db24_5bdb_244a),
    ),
    (
        "gif-codes-over-rows-39x37.gif",
        "04b118810ddad22e2d2316f2c01719d9fcceaaf2bccf22474f20f4796da611d3",
        Some(0xb649_c936_49db_3649),
    ),
    (
        "gif-codes-over-rows-interlaced-39x37.gif",
        "59bd923a8a45f5b91934c597f97fe2647bc37a5f1737b645cbb28f3bea9e4b3a",
        None,
    ),
    (
        "gif-codes-over-rows-interlaced-50x40.gif",
        "ead854dd84e69c63da501237b6d216696f1ffbf776df4f0981aa9a81784b3252",
        Some(0xa424_5bdb_dbb6_a424),
    ),
    (
        "gif-second-frame-alone-96x64.gif",
        "3b816571f06ff7617b1d866b4110b84c2aa2825357e18973194b31391d5a93f7",
        Some(0xd5de_40dd_40d5_44dd),
    ),
    (
        "png-appended-96x64.png",
        "a0ee4e93965afa2483b97c95bc5f2a21aab90cfd4d5019ea4216df4e2e74b9c2",
        Some(0xc2f9_d379_8329_8356),
    ),
    (
        "gif-96x64.gif",
        "28ffc38817477800f37b6392eaf407f7fd77c6237c19dc9aaa8868761ad2f023",
        Some(0xf0a7_0eb8_0155_df55),
    ),
    (
        "gif-frame-past-screen-64x48.gif",
        "73e2b57b6768709262030f7350d5ac150f6fd1283027448c3598e6cec034f654",
        Some(0xb649_b6a5_4ab4_b44b),
    ),
    (
        "gif-interlaced-96x64.gif",
        "cea37a6d2b3f5d401b360e13ac8e53ea863ba97ba3c8b12bfbbca31aa124711a",
        Some(0xf0a7_0eb8_0155_df55),
    ),
    (
        "gif-outside-palette-96x64.gif",
        "4a3848034699042b97e0c210e98507cd5a7e3508c85527db8af28ec343e0c49c",
        Some(0xd523_7ca3_5654_7c54),
    ),
    (
        "gif-small-frame-96x64.gif",
        "4f1290d3c4313346f6a7df696cc581db8d4358bef8f26ad1c27bfb9678265b55",
        Some(0xc0c0_3b3f_363c_3b39),
    ),
    (
        "gif-small-frame-interlaced-96x64.gif",
        "862faf0999b2fe4125c058786243d94280213472b827835c89c1492987617215",
        Some(0xc0c0_3b3f_363c_3b39),
    ),
    (
        "gif-transparent-96x64.gif",
        "7fd34a4fbdf070023306a750704cf891dd135000e3ab0b5f7e838213368a3f7e",
        Some(0xf0a7_0eb8_0155_df55),
    ),
    (
        "gif-truncated-96x64.gif",
        "faf1b9b6897e8a6ff495e88cd170b4d3c45b3454790bd72b94c6fe6791ed5370",
        None,
    ),
    (
        "gif87a-96x64.gif",
        "2dac0e07147729f5cd86e378b53937bcba67a9714f4a85ae3c503c232e8db05b",
        Some(0xf0a7_0eb8_0155_df55),
    ),
    (
        "png-grey-alpha16-96x64.png",
        "be473e1faf3918120f5f328472ac177d70206f77d0c5fe75dbc02557bd2bb1d0",
        Some(0x8080_8000_8000_8000),
    ),
    (
        "png-grey1-96x64.png",
        "df8ebc207b8a6f3cf56470452ea6ea0544fd0bf7748bfe076d657df46a11b3eb",
        Some(0xff00_ff00_ff00_ff00),
    ),
    (
        "png-grey16-96x64.png",
        "de6dd1fe26e9337d2b1950c325c0feea6c0095d1610b79d0f9f8614b516c492d",
        Some(0xc000_0000_0000_0000),
    ),
    (
        "png-grey8-96x64.png",
        "fcf11712ceae5afa105af1f19643f48eed907546bacead3b463702904c063b95",
        Some(0xc000_0000_0000_0000),
    ),
    (
        "png-iccp-96x64.png",
        "cefbc995a4c86b64077b844be9f604c8f8ec22e7184bc0b0c7dfd1738d1e8789",
        Some(0xc2f9_d379_8329_8356),
    ),
    (
        "png-no-iend-96x64.png",
        "8877f51074aa408e770ff3b3d1bfbd6fc346d80e51cad4214b96becd5e11ae85",
        None,
    ),
    (
        "png-palette-96x64.png",
        "2a98d23126768d5d959369e0776d8937e3ba505b4dc6485ba060f161c1ebe99f",
        Some(0xedb4_e84a_0dd8_13ab),
    ),
    (
        "png-palette-trns-96x64.png",
        "e783057f088cf9bb4d2bb11564127397b03c92a797516c0713a758435ec5992e",
        Some(0xedb4_e84a_0dd8_13ab),
    ),
    (
        "png-rgb16-96x64.png",
        "af6ebd0859849c8ba4960edf7adf4b902ccd54cf20d5d2929663a9550b781f78",
        Some(0xc2f9_d379_8329_8356),
    ),
    (
        "png-rgb8-32x32.png",
        "8dd6d3515f39dd9d53e3dd856a68316e61fbd65b7628ae2ab71a6e0263604711",
        Some(0xc0b5_8537_ea62_ad5a),
    ),
    (
        "png-rgb8-7x5.png",
        "4c183b0a3d57a6a6b041a91f774c373cc5ad0093017f9de075af4509dc28c973",
        Some(0xc39f_bc41_9644_69ec),
    ),
    (
        "png-rgb8-96x64.png",
        "b0c38b74d8e918ae1f69b3cf7e1e4fa91a9ab2248d10656f7e9129ad4ce09c06",
        Some(0xc2f9_d379_8329_8356),
    ),
    (
        "png-rgb8-interlaced-32x32.png",
        "5dfbfb0e135104e4fcdc7b9504c0e77daf53dcf1c17cf549ca409d1d58f1fdf5",
        Some(0xc0b5_8537_ea62_ad5a),
    ),
    (
        "png-rgb8-interlaced-7x5.png",
        "5c4615180e44cb9410f62f7bb523b27fbf6d38779627cff360067f71154af731",
        Some(0xc39f_bc41_9644_69ec),
    ),
    (
        "png-rgb8-interlaced-96x64.png",
        "2871928ba698d5853eb53c6885fe3cc67c10fb6d8d0b0770213fafcce71f8c7f",
        Some(0xc2f9_d379_8329_8356),
    ),
    (
        "png-rgba8-96x64.png",
        "793624bdf035d6c8b4acd13579a66b8c14f19e0a321e1a2386b07c98b805a13c",
        Some(0xc2f9_d379_8329_8356),
    ),
    (
        "png-truncated-idat-96x64.png",
        "c643c8ffc8d6157a87d0d0ec7ff4770f294c9688fa958df19430fae23e9deaaa",
        None,
    ),
    (
        "png-two-iccp-96x64.png",
        "9e3df12a93f8a0fadf969de0438b96ab3dec106a6ad62f42212e8856b2b60d75",
        Some(0xc2f9_d379_8329_8356),
    ),
];

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

pub const STUDY_PNG: &str = "png-rgb8-96x64.png";
pub const STUDY_GIF: &str = "gif-96x64.gif";
pub const STUDY_PNG_FINGERPRINT: &str = "c2f9d37983298356";
pub const STUDY_GIF_FINGERPRINT: &str = "f0a70eb80155df55";

pub fn study_fixture(name: &str) -> Vec<u8> {
    study_fixtures()[name].clone()
}

pub fn expected_fingerprints() -> Vec<String> {
    let mut fingerprints: Vec<String> = REFERENCE
        .iter()
        .filter_map(|(_, _, expected)| expected.map(|hash| format!("{hash:016x}")))
        .collect();
    fingerprints.sort();
    fingerprints.dedup();
    fingerprints
}

pub fn gif_marked(mark: [u8; 6]) -> Vec<u8> {
    let mut gif = study_fixture(STUDY_GIF);
    gif[..6].copy_from_slice(&mark);
    gif
}

pub fn other_png() -> Vec<u8> {
    let rows: Rows = (0..64)
        .map(|y| {
            (0..96)
                .map(|x| vec![(x * 29 + y * 3) % 251, (x * y) % 256, (x + y * 41) % 256])
                .collect()
        })
        .collect();
    png(96, 64, 2, 8, &rows, false, &[])
}

pub fn png_beyond_the_reference_bound() -> Vec<u8> {
    declared_png(20_000, 2)
}

pub fn damaged_png_just_under_the_reference_bound() -> Vec<u8> {
    declared_png(23_000, 0)
}

fn declared_png(side: u32, colour: u8) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&side.to_be_bytes());
    header.extend_from_slice(&side.to_be_bytes());
    header.extend_from_slice(&[8, colour, 0, 0, 0]);
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(chunk(b"IHDR", &header));
    out.extend(chunk(b"IDAT", &stored_zlib(&[0; 64])));
    out.extend(chunk(b"IEND", &[]));
    out
}

fn small_png_after(before_data: &[u8]) -> Vec<u8> {
    png(1, 1, 0, 8, &vec![vec![vec![7]]], false, before_data)
}

pub fn png_after_empty_chunks(count: usize) -> Vec<u8> {
    small_png_after(&chunk(b"prVt", &[]).repeat(count))
}

pub fn png_after_text_chunks(count: usize) -> Vec<u8> {
    small_png_after(&chunk(b"tEXt", b"a\0").repeat(count))
}

fn one_pixel_gif_screen() -> Vec<u8> {
    gif_header(
        b"GIF89a",
        (1, 1),
        &[[0, 0, 0], [255, 255, 255], [9, 9, 9], [3, 3, 3]],
    )
    .0
}

pub fn gif_after_comment_sub_blocks(count: usize) -> Vec<u8> {
    let mut out = one_pixel_gif_screen();
    out.extend_from_slice(&[0x21, 0xfe]);
    out.extend(b"\x01x".repeat(count));
    out.push(0);
    let rows = grid(1, 1, |_, _| 1);
    gif_frame(
        &mut out,
        &GifFrame {
            left: 0,
            top: 0,
            width: 1,
            height: 1,
            interlaced: false,
            rows: &rows,
        },
        2,
    );
    out
}

pub fn gif_of_clear_codes_in_one_byte_sub_blocks(count: usize) -> Vec<u8> {
    let mut out = one_pixel_gif_screen();
    out.extend_from_slice(&[0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2]);
    let codes = std::iter::repeat_n(4_u32, count).chain([1, 5]);
    let (mut data, mut gathered, mut bits) = (Vec::new(), 0_u64, 0_u32);
    for code in codes {
        gathered |= u64::from(code) << bits;
        bits += 3;
        while bits >= 8 {
            data.push((gathered & 0xff) as u8);
            gathered >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        data.push((gathered & 0xff) as u8);
    }
    for byte in data {
        out.extend_from_slice(&[1, byte]);
    }
    out.extend_from_slice(&[0, 0x3b]);
    out
}
