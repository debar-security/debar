#![allow(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]

pub(super) const START_OF_IMAGE: [u8; 2] = [0xff, 0xd8];
pub(super) const END_OF_IMAGE: [u8; 2] = [0xff, 0xd9];
pub(super) const BASELINE_FRAME: u8 = 0xc0;
pub(super) const PROGRESSIVE_FRAME: u8 = 0xc2;
pub(super) const HUFFMAN_TABLES: u8 = 0xc4;
pub(super) const START_OF_SCAN: u8 = 0xda;
pub(super) const QUANTISATION_TABLES: u8 = 0xdb;
pub(super) const RESTART_INTERVAL: u8 = 0xdd;
pub(super) const ADOBE: u8 = 0xee;
pub(super) const PICTURE_INFORMATION: u8 = 0xe0;
pub(super) const COMMENT: u8 = 0xfe;

pub(super) const TRANSFORM_YCBCR: u8 = 1;

pub(super) fn segment(out: &mut Vec<u8>, marker: u8, data: &[u8]) {
    out.extend([0xff, marker]);
    out.extend(((data.len() + 2) as u16).to_be_bytes());
    out.extend(data);
}

pub(super) fn adobe(transform: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut data = b"Adobe\0\x64\0\0\0\0".to_vec();
    data.push(transform);
    segment(&mut out, ADOBE, &data);
    out
}

pub(super) struct FrameEntry {
    pub(super) id: u8,
    pub(super) sampling: (usize, usize),
    pub(super) quantisation_table: u8,
}

pub(super) fn frame_header(
    out: &mut Vec<u8>,
    marker: u8,
    (width, height): (usize, usize),
    entries: &[FrameEntry],
) {
    let mut data = vec![8];
    data.extend((height as u16).to_be_bytes());
    data.extend((width as u16).to_be_bytes());
    data.push(entries.len() as u8);
    for entry in entries {
        let sampling = (entry.sampling.0 << 4 | entry.sampling.1) as u8;
        data.extend([entry.id, sampling, entry.quantisation_table]);
    }
    segment(out, marker, &data);
}

pub(super) fn scan_header(
    out: &mut Vec<u8>,
    components: &[(u8, u8)],
    (first, last): (u8, u8),
    approximation: (u8, u8),
) {
    let mut data = vec![components.len() as u8];
    for (id, tables) in components {
        data.extend([*id, *tables]);
    }
    data.extend([first, last, approximation.0 << 4 | approximation.1]);
    segment(out, START_OF_SCAN, &data);
}

pub(super) fn huffman_table(
    out: &mut Vec<u8>,
    head: u8,
    codes_of_each_length: [u8; 16],
    symbols: &[u8],
) {
    let mut data = vec![head];
    data.extend(codes_of_each_length);
    data.extend(symbols);
    segment(out, HUFFMAN_TABLES, &data);
}

#[derive(Default)]
pub(super) struct BitWriter {
    out: Vec<u8>,
    pending: u8,
    count: u8,
}

impl BitWriter {
    pub(super) fn put(&mut self, value: u32, length: u32) {
        for bit in (0..length).rev() {
            self.pending = self.pending << 1 | (value >> bit & 1) as u8;
            self.count += 1;
            if self.count == 8 {
                self.out.push(self.pending);
                if self.pending == 0xff {
                    self.out.push(0);
                }
                self.pending = 0;
                self.count = 0;
            }
        }
    }

    pub(super) fn put_magnitude(&mut self, value: i32, size: u32) {
        let extended = if value > 0 {
            value
        } else {
            value + (1 << size) - 1
        };
        self.put(extended as u32, size);
    }

    pub(super) fn finish(mut self) -> Vec<u8> {
        while self.count != 0 {
            self.put(1, 1);
        }
        self.out
    }
}

pub(super) fn size_of_magnitude(value: i32) -> u32 {
    value.unsigned_abs().bit_width()
}
