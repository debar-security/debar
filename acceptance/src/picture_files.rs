const PNG_MARK: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const STUDY_WIDTH: u32 = 96;
const STUDY_HEIGHT: u32 = 64;
const LARGEST_STORED_BLOCK: usize = 65_535;
const GIF_CODE_SIZE: u32 = 8;
const GIF_TRAILER: u8 = 0x3b;
const APPENDED: &[u8] = b"trailing bytes after the picture";
const TIMES_APPENDED: usize = 8;

pub const STUDY_PNG_FINGERPRINT: &str = "c2f9d37983298356";
pub const STUDY_GIF_FINGERPRINT: &str = "f0a70eb80155df55";
pub const SECOND_FRAME_FINGERPRINT: &str = "d5de40dd40d544dd";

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

fn adler32(bytes: &[u8]) -> u32 {
    let (mut low, mut high) = (1_u32, 0_u32);
    for byte in bytes {
        low = low.wrapping_add(u32::from(*byte)) % 65_521;
        high = high.wrapping_add(low) % 65_521;
    }
    (high << 16) | low
}

fn chunk(kind: &[u8], data: &[u8]) -> Vec<u8> {
    let body = [kind, data].concat();
    let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
    [
        &length.to_be_bytes()[..],
        &body,
        &crc32(&body).to_be_bytes(),
    ]
    .concat()
}

fn stored_zlib(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = data.chunks(LARGEST_STORED_BLOCK).collect();
    for (index, block) in blocks.iter().enumerate() {
        out.push(u8::from(index.wrapping_add(1) == blocks.len()));
        let length = u16::try_from(block.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn rgb_png(width: u32, height: u32, rows: &[u8]) -> Vec<u8> {
    let header = [
        &width.to_be_bytes()[..],
        &height.to_be_bytes(),
        &[8, 2, 0, 0, 0],
    ]
    .concat();
    [
        PNG_MARK,
        &chunk(b"IHDR", &header),
        &chunk(b"IDAT", &stored_zlib(rows)),
        &chunk(b"IEND", &[]),
    ]
    .concat()
}

fn whole_level(level: f64) -> u8 {
    (0..=u8::MAX)
        .rev()
        .find(|candidate| f64::from(*candidate) <= level)
        .unwrap_or(0)
}

#[must_use]
pub fn study_pattern_png() -> Vec<u8> {
    let mut rows = Vec::new();
    for y in 0..STUDY_HEIGHT {
        rows.push(0);
        for x in 0..STUDY_WIDTH {
            let red = 127.5 + 127.5 * (f64::from(x) / f64::from(STUDY_WIDTH) * 6.0).sin();
            let green = 127.5 + 127.5 * (f64::from(y) / f64::from(STUDY_HEIGHT) * 5.0).cos();
            let blue = x.wrapping_mul(7).wrapping_add(y.wrapping_mul(13)) % 256;
            rows.extend([
                whole_level(red),
                whole_level(green),
                u8::try_from(blue).unwrap_or(0),
            ]);
        }
    }
    rgb_png(STUDY_WIDTH, STUDY_HEIGHT, &rows)
}

#[must_use]
pub fn other_png() -> Vec<u8> {
    let row_bytes = 1 + 96 * 3;
    let rows: Vec<u8> = (0..64 * row_bytes)
        .map(|index| {
            if index % row_bytes == 0 {
                0
            } else {
                u8::try_from(index % 251).unwrap_or(0)
            }
        })
        .collect();
    rgb_png(STUDY_WIDTH, STUDY_HEIGHT, &rows)
}

#[must_use]
pub fn truncated_png() -> Vec<u8> {
    let whole = study_pattern_png();
    let data = whole
        .windows(4)
        .position(|window| window == b"IDAT")
        .unwrap_or(0);
    let length = whole
        .get(data.saturating_sub(4)..data)
        .and_then(|field| <[u8; 4]>::try_from(field).ok())
        .map_or(0, u32::from_be_bytes);
    let kept = data
        .saturating_add(4)
        .saturating_add(usize::try_from(length / 2).unwrap_or(0));
    whole.get(..kept).unwrap_or_default().to_vec()
}

#[must_use]
pub fn png_ending_after_its_data() -> Vec<u8> {
    let whole = study_pattern_png();
    let end = whole
        .windows(4)
        .position(|window| window == b"IEND")
        .unwrap_or(0);
    whole
        .get(..end.saturating_sub(4))
        .unwrap_or_default()
        .to_vec()
}

#[must_use]
pub fn png_beyond_the_reference_bound() -> Vec<u8> {
    let side = 20_000_u32.to_be_bytes();
    let header = [&side[..], &side, &[8, 2, 0, 0, 0]].concat();
    [
        PNG_MARK,
        &chunk(b"IHDR", &header),
        &chunk(b"IDAT", &stored_zlib(&[0; 64])),
        &chunk(b"IEND", &[]),
    ]
    .concat()
}

fn lzw(indices: &[u32]) -> Vec<u8> {
    let clear = 1_u32 << GIF_CODE_SIZE;
    let run = usize::try_from(clear.saturating_sub(2)).unwrap_or(1);
    let mut codes = Vec::new();
    for (index, value) in indices.iter().enumerate() {
        if index.checked_rem(run) == Some(0) {
            codes.push(clear);
        }
        codes.push(*value);
    }
    codes.push(clear.wrapping_add(1));
    let (mut out, mut gathered, mut bits) = (Vec::new(), 0_u64, 0_u32);
    for code in codes {
        gathered |= u64::from(code) << bits;
        bits = bits.wrapping_add(GIF_CODE_SIZE + 1);
        while bits >= 8 {
            out.push(gathered.to_le_bytes()[0]);
            gathered >>= 8;
            bits = bits.wrapping_sub(8);
        }
    }
    if bits > 0 {
        out.push(gathered.to_le_bytes()[0]);
    }
    out
}

fn frame(out: &mut Vec<u8>, index: impl Fn(u32, u32) -> u32) {
    out.extend_from_slice(&[0x2c, 0, 0, 0, 0, 96, 0, 64, 0, 0, 8]);
    let indices: Vec<u32> = (0..STUDY_HEIGHT)
        .flat_map(|y| (0..STUDY_WIDTH).map(move |x| (x, y)))
        .map(|(x, y)| index(x, y))
        .collect();
    let data = lzw(&indices);
    for part in data.chunks(255) {
        out.push(u8::try_from(part.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(part);
    }
    out.push(0);
}

fn first_frame_index(x: u32, y: u32) -> u32 {
    x.wrapping_mul(5).wrapping_add(y.wrapping_mul(3)) % 256
}

fn second_frame_index(x: u32, y: u32) -> u32 {
    x.wrapping_mul(17).wrapping_add(y.wrapping_mul(29)) % 256
}

fn gif_screen(mark: &[u8]) -> Vec<u8> {
    let mut out = mark.to_vec();
    out.extend_from_slice(&[96, 0, 64, 0, 0x87, 0, 0]);
    for index in 0..=u8::MAX {
        out.extend_from_slice(&[index, index.wrapping_mul(3), index.wrapping_mul(7)]);
    }
    out
}

#[must_use]
pub fn study_gif(mark: &[u8]) -> Vec<u8> {
    let mut out = gif_screen(mark);
    frame(&mut out, first_frame_index);
    out.push(GIF_TRAILER);
    out
}

#[must_use]
pub fn animated_gif() -> Vec<u8> {
    let mut out = gif_screen(b"GIF89a");
    frame(&mut out, first_frame_index);
    out.extend_from_slice(&[0x21, 0xf9, 0x04, 0x00, 0x0a, 0x00, 0x00, 0x00]);
    frame(&mut out, second_frame_index);
    out.push(GIF_TRAILER);
    out
}

#[must_use]
pub fn second_frame_alone_gif() -> Vec<u8> {
    let mut out = gif_screen(b"GIF89a");
    frame(&mut out, second_frame_index);
    out.push(GIF_TRAILER);
    out
}

#[must_use]
pub fn truncated_gif() -> Vec<u8> {
    let whole = study_gif(b"GIF89a");
    let kept = whole.len().saturating_mul(2) / 3;
    whole.get(..kept).unwrap_or_default().to_vec()
}

#[must_use]
pub fn with_bytes_appended(picture: &[u8]) -> Vec<u8> {
    [picture, &APPENDED.repeat(TIMES_APPENDED)].concat()
}

#[must_use]
pub fn jpeg_marks() -> Vec<u8> {
    [
        &[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10][..],
        b"JFIF\0",
        &[1, 1, 0, 0, 1, 0, 1, 0, 0, 0xff, 0xd9],
    ]
    .concat()
}
