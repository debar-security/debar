#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

use std::collections::BTreeMap;
use std::io::Write as _;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use super::jpegs;

pub const BYTE: u16 = 1;
pub const ASCII: u16 = 2;
pub const SHORT: u16 = 3;
pub const LONG: u16 = 4;
pub const RATIONAL: u16 = 5;
pub const UNDEFINED: u16 = 7;
pub const SLONG: u16 = 9;
pub const FLOAT: u16 = 11;
pub const LONG8: u16 = 16;

pub const IMAGE_WIDTH: u16 = 256;
pub const IMAGE_LENGTH: u16 = 257;
pub const BITS_PER_SAMPLE: u16 = 258;
pub const COMPRESSION: u16 = 259;
pub const PHOTOMETRIC: u16 = 262;
pub const STRIP_OFFSETS: u16 = 273;
pub const ORIENTATION: u16 = 274;
pub const SAMPLES_PER_PIXEL: u16 = 277;
pub const ROWS_PER_STRIP: u16 = 278;
pub const STRIP_BYTE_COUNTS: u16 = 279;
pub const PLANAR_CONFIGURATION: u16 = 284;
pub const PREDICTOR: u16 = 317;
pub const COLOR_MAP: u16 = 320;
pub const TILE_WIDTH: u16 = 322;
pub const TILE_LENGTH: u16 = 323;
pub const TILE_OFFSETS: u16 = 324;
pub const TILE_BYTE_COUNTS: u16 = 325;
pub const EXTRA_SAMPLES: u16 = 338;
pub const SAMPLE_FORMAT: u16 = 339;
pub const JPEG_TABLES: u16 = 347;

pub const WHITE_IS_ZERO: u16 = 0;
pub const BLACK_IS_ZERO: u16 = 1;
pub const RGB: u16 = 2;
pub const PALETTE: u16 = 3;
pub const MASK: u16 = 4;
pub const SEPARATED: u16 = 5;
pub const YCBCR: u16 = 6;
pub const CIELAB: u16 = 8;

pub const NONE: u16 = 1;
pub const HUFFMAN: u16 = 2;
pub const GROUP_3: u16 = 3;
pub const GROUP_4: u16 = 4;
pub const LZW: u16 = 5;
pub const OLD_JPEG: u16 = 6;
pub const JPEG: u16 = 7;
pub const DEFLATE: u16 = 8;
pub const PACKBITS: u16 = 32_773;
pub const OLD_DEFLATE: u16 = 32_946;
pub const ZSTD: u16 = 50_000;

pub const VALUE_LIST_BOUND: u32 = 256 * 1024 * 1024 / 32;

#[derive(Clone, Debug)]
pub enum Values {
    Numbers(Vec<u64>),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub tag: u16,
    pub kind: u16,
    pub values: Values,
    pub count: Option<u32>,
}

pub fn entry(tag: u16, kind: u16, numbers: &[u64]) -> Entry {
    Entry {
        tag,
        kind,
        values: Values::Numbers(numbers.to_vec()),
        count: None,
    }
}

pub fn bytes_entry(tag: u16, kind: u16, bytes: &[u8]) -> Entry {
    Entry {
        tag,
        kind,
        values: Values::Bytes(bytes.to_vec()),
        count: None,
    }
}

pub fn counted_entry(tag: u16, kind: u16, bytes: &[u8], count: u32) -> Entry {
    Entry {
        count: Some(count),
        ..bytes_entry(tag, kind, bytes)
    }
}

fn type_size(kind: u16) -> usize {
    match kind {
        SHORT | 8 => 2,
        LONG | SLONG | FLOAT | 13 => 4,
        RATIONAL | 10 | 12 | LONG8 | 17 | 18 => 8,
        _ => 1,
    }
}

fn number_bytes(kind: u16, value: u64, big_endian: bool) -> Vec<u8> {
    let width = match kind {
        RATIONAL | 10 => 4,
        other => type_size(other),
    };
    let bytes = value.to_le_bytes();
    let mut out = bytes[..width].to_vec();
    if big_endian {
        out.reverse();
    }
    out
}

fn word(value: u32, big_endian: bool) -> [u8; 4] {
    if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

fn half_word(value: u16, big_endian: bool) -> [u8; 2] {
    if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

fn packed_entries(entries: &[Entry], big_endian: bool, ifd_at: usize) -> (Vec<u8>, Vec<u8>) {
    let mut body = half_word(entries.len() as u16, big_endian).to_vec();
    let mut extra = Vec::new();
    let extra_at = ifd_at + 2 + 12 * entries.len() + 4;
    for item in entries {
        let (raw, natural_count) = match &item.values {
            Values::Bytes(bytes) => (bytes.clone(), bytes.len() / type_size(item.kind)),
            Values::Numbers(numbers) => {
                let raw: Vec<u8> = numbers
                    .iter()
                    .flat_map(|value| number_bytes(item.kind, *value, big_endian))
                    .collect();
                let per_value = if matches!(item.kind, RATIONAL | 10) {
                    2
                } else {
                    1
                };
                (raw, numbers.len() / per_value)
            }
        };
        let count = item.count.unwrap_or(natural_count as u32);
        let field = if raw.len() <= 4 {
            let mut field = raw.clone();
            field.resize(4, 0);
            field
        } else {
            let field = word((extra_at + extra.len()) as u32, big_endian).to_vec();
            extra.extend_from_slice(&raw);
            if extra.len() % 2 == 1 {
                extra.push(0);
            }
            field
        };
        body.extend_from_slice(&half_word(item.tag, big_endian));
        body.extend_from_slice(&half_word(item.kind, big_endian));
        body.extend_from_slice(&word(count, big_endian));
        body.extend_from_slice(&field);
    }
    (body, extra)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chunks {
    Strips { rows_per_strip: Option<u32> },
    Tiles { width: u32, length: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextDirectory {
    None,
    Itself,
    At(u32),
}

#[derive(Clone, Debug)]
pub struct Tiff {
    pub width: u32,
    pub height: u32,
    pub photometric: u16,
    pub samples: u16,
    pub bits: u16,
    pub float: bool,
    pub big_endian: bool,
    pub compression: u16,
    pub predictor: u16,
    pub chunks: Chunks,
    pub seed: u32,
    pub sample_format: Option<Vec<u64>>,
    pub entries_added: Vec<Entry>,
    pub entries_appended: Vec<Entry>,
    pub tags_dropped: Vec<u16>,
    pub chunk_data: Option<Vec<Vec<u8>>>,
    pub byte_counts: Option<Vec<u64>>,
    pub offsets: Option<Vec<u64>>,
    pub offsets_type: u16,
    pub byte_counts_type: u16,
    pub dimensions_type: u16,
    pub next_directory: NextDirectory,
    pub directory_first: bool,
}

pub fn picture(width: u32, height: u32, photometric: u16, samples: u16, bits: u16) -> Tiff {
    Tiff {
        width,
        height,
        photometric,
        samples,
        bits,
        float: false,
        big_endian: false,
        compression: NONE,
        predictor: 1,
        chunks: Chunks::Strips {
            rows_per_strip: Some(height),
        },
        seed: 0,
        sample_format: None,
        entries_added: Vec::new(),
        entries_appended: Vec::new(),
        tags_dropped: Vec::new(),
        chunk_data: None,
        byte_counts: None,
        offsets: None,
        offsets_type: LONG,
        byte_counts_type: LONG,
        dimensions_type: LONG,
        next_directory: NextDirectory::None,
        directory_first: false,
    }
}

pub fn rgb8(width: u32, height: u32) -> Tiff {
    picture(width, height, RGB, 3, 8)
}

pub fn grey8(width: u32, height: u32) -> Tiff {
    picture(width, height, BLACK_IS_ZERO, 1, 8)
}

pub fn rgb_float(width: u32, height: u32, samples: u16) -> Tiff {
    Tiff {
        float: true,
        ..picture(width, height, RGB, samples, 32)
    }
}

impl Tiff {
    pub fn big_endian(self) -> Self {
        Self {
            big_endian: true,
            ..self
        }
    }

    pub fn compressed(self, compression: u16) -> Self {
        Self {
            compression,
            ..self
        }
    }

    pub fn predicted(self, predictor: u16) -> Self {
        Self { predictor, ..self }
    }

    pub fn rows_per_strip(self, rows: u32) -> Self {
        Self {
            chunks: Chunks::Strips {
                rows_per_strip: Some(rows),
            },
            ..self
        }
    }

    pub fn without_rows_per_strip(self) -> Self {
        Self {
            chunks: Chunks::Strips {
                rows_per_strip: None,
            },
            ..self
        }
    }

    pub fn tiled(self, width: u32, length: u32) -> Self {
        Self {
            chunks: Chunks::Tiles { width, length },
            ..self
        }
    }

    pub fn with(mut self, added: Entry) -> Self {
        self.entries_added.push(added);
        self
    }

    pub fn appended(mut self, added: Entry) -> Self {
        self.entries_appended.push(added);
        self
    }

    pub fn without(mut self, tag: u16) -> Self {
        self.tags_dropped.push(tag);
        self
    }

    pub fn with_sample_format(self, formats: &[u64]) -> Self {
        Self {
            sample_format: Some(formats.to_vec()),
            ..self
        }
    }

    pub fn with_chunk_data(self, chunks: Vec<Vec<u8>>) -> Self {
        Self {
            chunk_data: Some(chunks),
            ..self
        }
    }

    pub fn with_byte_counts(self, counts: &[u64]) -> Self {
        Self {
            byte_counts: Some(counts.to_vec()),
            ..self
        }
    }

    pub fn with_offsets(self, offsets: &[u64]) -> Self {
        Self {
            offsets: Some(offsets.to_vec()),
            ..self
        }
    }

    pub fn seeded(self, seed: u32) -> Self {
        Self { seed, ..self }
    }

    pub fn next(self, next_directory: NextDirectory) -> Self {
        Self {
            next_directory,
            ..self
        }
    }

    pub fn directory_before_its_data(self) -> Self {
        Self {
            directory_first: true,
            ..self
        }
    }

    fn sample_value(&self, x: u32, y: u32, sample: u32) -> u64 {
        let (x, y, sample, seed) = (
            u64::from(x),
            u64::from(y),
            u64::from(sample),
            u64::from(self.seed),
        );
        match self.bits {
            1 => (x / 3 + y / 2 + seed) % 2,
            8 => (x * 7 + y * 13 + sample * 50 + seed) % 256,
            bits => {
                let top = if bits >= 64 { u64::MAX } else { 1 << bits };
                ((x * 2_654_435_761 + y * 40_503 + sample * 9_973 + seed * 31) >> 3) % top
            }
        }
    }

    fn float_value(&self, x: u32, y: u32, sample: u32) -> f32 {
        let step =
            (u64::from(x) * 37 + u64::from(y) * 11 + u64::from(sample) * 71 + u64::from(self.seed))
                % 97;
        (step as f64 / 96.0 * 1.1 - 0.05) as f32
    }

    fn row_samples(&self, y: u32, from: u32, to: u32) -> Vec<Option<(u32, u32)>> {
        (from..to)
            .map(|x| (x < self.width && y < self.height).then_some((x, y)))
            .collect()
    }

    fn packed_row(&self, pixels: &[Option<(u32, u32)>]) -> Vec<u8> {
        let samples = u32::from(self.samples);
        if self.float {
            let values: Vec<f32> = pixels
                .iter()
                .flat_map(|pixel| {
                    (0..samples).map(move |sample| match pixel {
                        Some((x, y)) => self.float_value(*x, *y, sample),
                        None => 0.0,
                    })
                })
                .collect();
            if self.predictor == 3 {
                let big: Vec<u8> = values.iter().flat_map(|v| v.to_be_bytes()).collect();
                return float_predicted(&big, usize::from(self.samples), 4);
            }
            let mut row: Vec<u8> = Vec::new();
            let mut previous: Vec<u32> = Vec::new();
            for (index, value) in values.iter().enumerate() {
                let mut bits = value.to_bits();
                if self.predictor == 2 && index >= usize::from(self.samples) {
                    bits = bits.wrapping_sub(previous[index - usize::from(self.samples)]);
                }
                previous.push(value.to_bits());
                row.extend_from_slice(&word(bits, self.big_endian));
            }
            return row;
        }
        let values: Vec<u64> = pixels
            .iter()
            .flat_map(|pixel| {
                (0..samples).map(move |sample| match pixel {
                    Some((x, y)) => self.sample_value(*x, *y, sample),
                    None => 0,
                })
            })
            .collect();
        let values: Vec<u64> = if self.predictor == 2 {
            let mask = if self.bits >= 64 {
                u64::MAX
            } else {
                (1 << self.bits) - 1
            };
            values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    if index < usize::from(self.samples) {
                        *value
                    } else {
                        value.wrapping_sub(values[index - usize::from(self.samples)]) & mask
                    }
                })
                .collect()
        } else {
            values
        };
        packed_values(&values, self.bits, self.big_endian)
    }

    pub fn raw_chunks(&self) -> Vec<Vec<u8>> {
        match self.chunks {
            Chunks::Strips { rows_per_strip } => {
                let rows = rows_per_strip.unwrap_or(self.height);
                let step = if rows > 0 && rows < self.height {
                    rows
                } else {
                    self.height
                };
                (0..self.height.div_ceil(step.max(1)))
                    .map(|strip| {
                        let first = strip * step;
                        (first..(first + step).min(self.height))
                            .flat_map(|y| self.packed_row(&self.row_samples(y, 0, self.width)))
                            .collect()
                    })
                    .collect()
            }
            Chunks::Tiles { width, length } => {
                let mut tiles = Vec::new();
                for top in (0..self.height).step_by(length as usize) {
                    for left in (0..self.width).step_by(width as usize) {
                        tiles.push(
                            (top..top + length)
                                .flat_map(|y| {
                                    self.packed_row(&self.row_samples(y, left, left + width))
                                })
                                .collect(),
                        );
                    }
                }
                tiles
            }
        }
    }

    pub fn encoded_chunks(&self) -> Vec<Vec<u8>> {
        if let Some(chunks) = &self.chunk_data {
            return chunks.clone();
        }
        self.raw_chunks()
            .iter()
            .map(|raw| compressed(raw, self.compression))
            .collect()
    }

    fn entries(&self, offsets: &[u64], counts: &[u64]) -> Vec<Entry> {
        let mut entries: BTreeMap<u16, Entry> = BTreeMap::new();
        let mut put = |item: Entry| {
            entries.insert(item.tag, item);
        };
        put(entry(
            IMAGE_WIDTH,
            self.dimensions_type,
            &[u64::from(self.width)],
        ));
        put(entry(
            IMAGE_LENGTH,
            self.dimensions_type,
            &[u64::from(self.height)],
        ));
        put(entry(
            BITS_PER_SAMPLE,
            SHORT,
            &vec![u64::from(self.bits); usize::from(self.samples)],
        ));
        put(entry(COMPRESSION, SHORT, &[u64::from(self.compression)]));
        put(entry(PHOTOMETRIC, SHORT, &[u64::from(self.photometric)]));
        put(entry(SAMPLES_PER_PIXEL, SHORT, &[u64::from(self.samples)]));
        let offsets = self.offsets.clone().unwrap_or_else(|| offsets.to_vec());
        let counts = self.byte_counts.clone().unwrap_or_else(|| counts.to_vec());
        match self.chunks {
            Chunks::Strips { rows_per_strip } => {
                put(entry(STRIP_OFFSETS, self.offsets_type, &offsets));
                if let Some(rows) = rows_per_strip {
                    put(entry(ROWS_PER_STRIP, LONG, &[u64::from(rows)]));
                }
                put(entry(STRIP_BYTE_COUNTS, self.byte_counts_type, &counts));
            }
            Chunks::Tiles { width, length } => {
                put(entry(TILE_WIDTH, LONG, &[u64::from(width)]));
                put(entry(TILE_LENGTH, LONG, &[u64::from(length)]));
                put(entry(TILE_OFFSETS, self.offsets_type, &offsets));
                put(entry(TILE_BYTE_COUNTS, self.byte_counts_type, &counts));
            }
        }
        if self.predictor != 1 {
            put(entry(PREDICTOR, SHORT, &[u64::from(self.predictor)]));
        }
        if self.float {
            put(entry(
                SAMPLE_FORMAT,
                SHORT,
                &vec![3; usize::from(self.samples)],
            ));
        }
        if let Some(formats) = &self.sample_format {
            put(entry(SAMPLE_FORMAT, SHORT, formats));
        }
        for added in &self.entries_added {
            put(added.clone());
        }
        for dropped in &self.tags_dropped {
            entries.remove(dropped);
        }
        let mut entries: Vec<Entry> = entries.into_values().collect();
        entries.extend(self.entries_appended.iter().cloned());
        entries
    }

    fn placed(chunks: &[Vec<u8>], start: usize) -> (Vec<u64>, Vec<u8>) {
        let mut position = start;
        let mut offsets = Vec::new();
        let mut payload = Vec::new();
        for chunk in chunks {
            offsets.push(position as u64);
            payload.extend_from_slice(chunk);
            position += chunk.len();
            if position % 2 == 1 {
                payload.push(0);
                position += 1;
            }
        }
        (offsets, payload)
    }

    fn next_word(&self, ifd_at: usize) -> [u8; 4] {
        word(
            match self.next_directory {
                NextDirectory::None => 0,
                NextDirectory::Itself => ifd_at as u32,
                NextDirectory::At(offset) => offset,
            },
            self.big_endian,
        )
    }

    pub fn encoded(&self) -> Vec<u8> {
        let mut file = if self.big_endian {
            b"MM\0*".to_vec()
        } else {
            b"II*\0".to_vec()
        };
        if self.directory_first {
            let chunks = self.encoded_chunks();
            let counts: Vec<u64> = chunks.iter().map(|chunk| chunk.len() as u64).collect();
            let (offsets, _) = Self::placed(&chunks, 8);
            let (body, extra) =
                packed_entries(&self.entries(&offsets, &counts), self.big_endian, 8);
            let data_at = 8 + body.len() + 4 + extra.len();
            let (offsets, payload) = Self::placed(&chunks, data_at);
            let (body, extra) =
                packed_entries(&self.entries(&offsets, &counts), self.big_endian, 8);
            file.extend_from_slice(&word(8, self.big_endian));
            file.extend_from_slice(&body);
            file.extend_from_slice(&self.next_word(8));
            file.extend_from_slice(&extra);
            file.extend_from_slice(&payload);
            return file;
        }
        let (body, ifd_at) = self.placed_at(8);
        file.extend_from_slice(&word(ifd_at as u32, self.big_endian));
        file.extend(body);
        file
    }

    pub fn placed_at(&self, start: usize) -> (Vec<u8>, usize) {
        let chunks = self.encoded_chunks();
        let counts: Vec<u64> = chunks.iter().map(|chunk| chunk.len() as u64).collect();
        let (offsets, mut out) = Self::placed(&chunks, start);
        let ifd_at = start + out.len();
        let (body, extra) =
            packed_entries(&self.entries(&offsets, &counts), self.big_endian, ifd_at);
        out.extend(body);
        out.extend_from_slice(&self.next_word(ifd_at));
        out.extend(extra);
        (out, ifd_at)
    }
}

fn packed_values(values: &[u64], bits: u16, big_endian: bool) -> Vec<u8> {
    match bits {
        8 => values.iter().map(|value| *value as u8).collect(),
        16 => values
            .iter()
            .flat_map(|value| half_word(*value as u16, big_endian))
            .collect(),
        32 => values
            .iter()
            .flat_map(|value| word(*value as u32, big_endian))
            .collect(),
        64 => values
            .iter()
            .flat_map(|value| {
                if big_endian {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                }
            })
            .collect(),
        _ => {
            let mut out = Vec::new();
            let mut pending = 0_u32;
            let mut held = 0_u16;
            for value in values {
                pending = (pending << bits) | (*value as u32);
                held += bits;
                if held == 8 {
                    out.push(pending as u8);
                    pending = 0;
                    held = 0;
                }
            }
            if held > 0 {
                out.push((pending << (8 - held)) as u8);
            }
            out
        }
    }
}

fn float_predicted(big_endian_row: &[u8], samples: usize, sample_bytes: usize) -> Vec<u8> {
    let length = big_endian_row.len();
    let count = length / sample_bytes;
    let mut planes = vec![0_u8; length];
    for value in 0..count {
        for byte in 0..sample_bytes {
            planes[byte * count + value] = big_endian_row[value * sample_bytes + byte];
        }
    }
    let mut out = planes.clone();
    for index in (samples..length).rev() {
        out[index] = planes[index].wrapping_sub(planes[index - samples]);
    }
    out
}

pub fn compressed(raw: &[u8], compression: u16) -> Vec<u8> {
    match compression {
        PACKBITS => packbits(raw),
        LZW => lzw(raw),
        DEFLATE | OLD_DEFLATE => deflated(raw),
        _ => raw.to_vec(),
    }
}

pub fn deflated(raw: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw).unwrap();
    encoder.finish().unwrap()
}

pub fn packbits(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let mut end = at;
        while end < data.len() && end - at < 128 && data[end] == data[at] {
            end += 1;
        }
        if end - at >= 3 {
            out.push((257 - (end - at)) as u8);
            out.push(data[at]);
            at = end;
            continue;
        }
        end = at;
        while end < data.len()
            && end - at < 128
            && !(end + 2 < data.len() && data[end] == data[end + 1] && data[end] == data[end + 2])
        {
            end += 1;
        }
        out.push((end - at - 1) as u8);
        out.extend_from_slice(&data[at..end]);
        at = end;
    }
    out
}

struct MostSignificantFirst {
    out: Vec<u8>,
    pending: u64,
    held: u32,
}

impl MostSignificantFirst {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            pending: 0,
            held: 0,
        }
    }

    fn put(&mut self, value: u32, length: u32) {
        self.pending = (self.pending << length) | u64::from(value);
        self.held += length;
        while self.held >= 8 {
            self.out.push((self.pending >> (self.held - 8)) as u8);
            self.held -= 8;
            self.pending &= (1 << self.held) - 1;
        }
    }

    fn put_bits(&mut self, bits: &str) {
        for bit in bits.bytes() {
            self.put(u32::from(bit == b'1'), 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.held > 0 {
            self.out.push((self.pending << (8 - self.held)) as u8);
        }
        self.out
    }
}

const LZW_CLEAR: u32 = 256;
const LZW_END: u32 = 257;

pub fn lzw(data: &[u8]) -> Vec<u8> {
    lzw_coded(data, true)
}

pub fn lzw_coded(data: &[u8], end: bool) -> Vec<u8> {
    let mut writer = MostSignificantFirst::new();
    let mut width = 9;
    let fresh =
        || -> BTreeMap<Vec<u8>, u32> { (0..=255_u8).map(|b| (vec![b], u32::from(b))).collect() };
    let mut table = fresh();
    let mut next = 258_u32;
    writer.put(LZW_CLEAR, width);
    let mut current: Vec<u8> = Vec::new();
    for byte in data {
        let mut extended = current.clone();
        extended.push(*byte);
        if table.contains_key(&extended) {
            current = extended;
            continue;
        }
        writer.put(table[&current], width);
        table.insert(extended, next);
        next += 1;
        if next >= (1 << width) && width < 12 {
            width += 1;
        }
        if next >= 4094 {
            writer.put(LZW_CLEAR, width);
            width = 9;
            table = fresh();
            next = 258;
        }
        current = vec![*byte];
    }
    if !current.is_empty() {
        writer.put(table[&current], width);
        if next + 1 >= (1 << width) && width < 12 {
            width += 1;
        }
    }
    if end {
        writer.put(LZW_END, width);
    }
    writer.finish()
}

pub fn lzw_clear_codes(count: usize) -> Vec<u8> {
    let mut writer = MostSignificantFirst::new();
    let mut written = 0;
    while written < count || writer.held != 0 {
        writer.put(LZW_CLEAR, 9);
        written += 1;
    }
    writer.finish()
}

const GROUP_4_VERTICAL: [&str; 7] = ["0000010", "000010", "010", "1", "011", "000011", "0000011"];
const GROUP_4_PASS: &str = "0001";
const GROUP_4_HORIZONTAL: &str = "001";
const GROUP_4_END: &str = "000000000001000000000001";
const WHITE_RUN_OF_EIGHT: &str = "10011";
const BLACK_RUN_OF_EIGHT: &str = "000101";

fn changes(line: &[bool], after: Option<usize>, colour: bool) -> usize {
    let start = after.map_or(0, |at| at + 1);
    (start..line.len())
        .find(|at| {
            let before = if *at == 0 { false } else { line[at - 1] };
            line[*at] != before && line[*at] != colour
        })
        .unwrap_or(line.len())
}

fn next_change(line: &[bool], after: Option<usize>) -> usize {
    let start = after.map_or(0, |at| at + 1);
    (start..line.len())
        .find(|at| {
            let before = if *at == 0 { false } else { line[at - 1] };
            line[*at] != before
        })
        .unwrap_or(line.len())
}

pub fn group_4(lines: &[Vec<bool>], end: bool) -> Vec<u8> {
    let mut writer = MostSignificantFirst::new();
    let mut reference = vec![false; lines.first().map_or(0, Vec::len)];
    for line in lines {
        let width = line.len();
        let mut a0: Option<usize> = None;
        let mut colour = false;
        while a0.is_none_or(|at| at < width) {
            let a1 = next_change(line, a0);
            let b1 = changes(&reference, a0, colour);
            let b2 = next_change(&reference, Some(b1).filter(|b| *b < width));
            if b2 < a1 && b1 < width {
                writer.put_bits(GROUP_4_PASS);
                a0 = Some(b2);
            } else if a1.abs_diff(b1) <= 3 {
                writer.put_bits(GROUP_4_VERTICAL[(a1 as isize - b1 as isize + 3) as usize]);
                a0 = Some(a1);
                colour = !colour;
            } else {
                let a2 = next_change(line, Some(a1).filter(|a| *a < width));
                let from = a0.unwrap_or(0);
                assert!(
                    a1 - from == 8 && a2 - a1 == 8 && !colour,
                    "the Group 4 builder codes only runs of eight in horizontal mode"
                );
                writer.put_bits(GROUP_4_HORIZONTAL);
                writer.put_bits(WHITE_RUN_OF_EIGHT);
                writer.put_bits(BLACK_RUN_OF_EIGHT);
                a0 = Some(a2);
            }
        }
        reference.clone_from(line);
    }
    if end {
        writer.put_bits(GROUP_4_END);
    }
    writer.finish()
}

pub fn group_4_lines(width: usize, height: usize) -> Vec<Vec<bool>> {
    (0..height)
        .map(|y| {
            let shift = 2 * (y / 16);
            (0..width)
                .map(|x| x >= shift && ((x - shift) / 8) % 2 == 1)
                .collect()
        })
        .collect()
}

pub fn group_4_picture(width: u32, height: u32, photometric: u16) -> Tiff {
    let lines = group_4_lines(width as usize, height as usize);
    picture(width, height, photometric, 1, 1)
        .compressed(GROUP_4)
        .with_chunk_data(vec![group_4(&lines, true)])
}

struct LeastSignificantFirst {
    out: Vec<u8>,
    pending: u64,
    held: u32,
}

impl LeastSignificantFirst {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            pending: 0,
            held: 0,
        }
    }

    fn bits(&mut self, value: u32, count: u32) {
        self.pending |= u64::from(value) << self.held;
        self.held += count;
        while self.held >= 8 {
            self.out.push(self.pending as u8);
            self.pending >>= 8;
            self.held -= 8;
        }
    }

    fn code(&mut self, code: u32, length: u32) {
        for bit in (0..length).rev() {
            self.bits((code >> bit) & 1, 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.held > 0 {
            self.out.push(self.pending as u8);
        }
        self.out
    }
}

fn canonical_codes(lengths: &[u32]) -> Vec<(u32, u32)> {
    let mut counts = [0_u32; 16];
    for length in lengths {
        counts[*length as usize] += 1;
    }
    counts[0] = 0;
    let mut next = [0_u32; 16];
    let mut code = 0;
    for length in 1..16 {
        code = (code + counts[length - 1]) << 1;
        next[length] = code;
    }
    lengths
        .iter()
        .map(|length| {
            let code = next[*length as usize];
            next[*length as usize] += 1;
            (*length, code)
        })
        .collect()
}

fn adler32(bytes: &[u8]) -> u32 {
    let (mut low, mut high) = (1_u32, 0_u32);
    for byte in bytes {
        low = (low + u32::from(*byte)) % 65_521;
        high = (high + low) % 65_521;
    }
    (high << 16) | low
}

pub fn deflate_with_one_distance_code(raw: &[u8], distance_length: u32) -> Vec<u8> {
    const CODE_LENGTH_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut writer = LeastSignificantFirst::new();
    writer.bits(1, 1);
    writer.bits(2, 2);
    writer.bits(0, 5);
    writer.bits(0, 5);
    writer.bits(15, 4);
    let mut code_lengths = [0_u32; 19];
    code_lengths[8] = 1;
    code_lengths[9] = 2;
    code_lengths[distance_length as usize] = 2;
    for symbol in CODE_LENGTH_ORDER {
        writer.bits(code_lengths[symbol], 3);
    }
    let length_codes = canonical_codes(&code_lengths);
    let mut lengths: Vec<u32> = vec![8; 255];
    lengths.extend([9, 9, distance_length]);
    for length in &lengths {
        let (bits, code) = length_codes[*length as usize];
        writer.code(code, bits);
    }
    let literal_codes = canonical_codes(&lengths[..257]);
    for byte in raw {
        let (bits, code) = literal_codes[usize::from(*byte)];
        writer.code(code, bits);
    }
    let (bits, code) = literal_codes[256];
    writer.code(code, bits);
    let mut out = vec![0x78, 0x01];
    out.extend(writer.finish());
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

fn jpeg_split(jpeg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut tables = vec![0xff, 0xd8];
    let mut stream = vec![0xff, 0xd8];
    let mut position = 2;
    while position + 4 <= jpeg.len() {
        let marker = jpeg[position + 1];
        let length = usize::from(u16::from_be_bytes([jpeg[position + 2], jpeg[position + 3]]));
        let segment = &jpeg[position..position + 2 + length];
        if marker == 0xda {
            stream.extend_from_slice(&jpeg[position..]);
            break;
        }
        if matches!(marker, 0xdb | 0xc4) {
            tables.extend_from_slice(segment);
        } else {
            stream.extend_from_slice(segment);
        }
        position += 2 + length;
    }
    tables.extend_from_slice(&[0xff, 0xd9]);
    (tables, stream)
}

fn jpeg_strips(jpeg: impl Fn(u16) -> jpegs::Jpeg, height: u32, rows: u32) -> Vec<Vec<u8>> {
    (0..height.div_ceil(rows))
        .map(|strip| {
            let strip_rows = rows.min(height - strip * rows);
            let mut picture = jpeg(strip_rows as u16);
            picture.pattern = strip;
            picture.encoded()
        })
        .collect()
}

pub fn jpeg_picture(photometric: u16, samples: u16, jpeg: &jpegs::Jpeg) -> Tiff {
    picture(
        u32::from(jpeg.width),
        u32::from(jpeg.height),
        photometric,
        samples,
        8,
    )
    .compressed(JPEG)
    .with_chunk_data(vec![jpeg.encoded()])
}

pub fn jpeg_with_tables(width: u16, height: u16, rows: u16) -> Tiff {
    let strips = jpeg_strips(
        |rows| jpegs::grey(width, rows),
        u32::from(height),
        u32::from(rows),
    );
    let tables = jpeg_split(&strips[0]).0;
    let abbreviated: Vec<Vec<u8>> = strips.iter().map(|strip| jpeg_split(strip).1).collect();
    picture(u32::from(width), u32::from(height), BLACK_IS_ZERO, 1, 8)
        .compressed(JPEG)
        .rows_per_strip(u32::from(rows))
        .with_chunk_data(abbreviated)
        .with(bytes_entry(JPEG_TABLES, UNDEFINED, &tables))
}

pub fn declared(
    width: u32,
    height: u32,
    photometric: u16,
    samples: u16,
    bits: u16,
    byte_count: u64,
) -> Tiff {
    picture(width, height, photometric, samples, bits)
        .with_chunk_data(vec![Vec::new()])
        .with_byte_counts(&[byte_count])
}

pub fn strips_sharing_one_chunk(width: u32, height: u32, compression: u16, chunk: &[u8]) -> Tiff {
    let offset = 8_u64;
    picture(width, height, BLACK_IS_ZERO, 1, 8)
        .compressed(compression)
        .rows_per_strip(1)
        .with_chunk_data(vec![chunk.to_vec()])
        .with_offsets(&vec![offset; height as usize])
        .with_byte_counts(&vec![chunk.len() as u64; height as usize])
}

fn cut(bytes: &[u8], length: usize) -> Vec<u8> {
    bytes[..length.min(bytes.len())].to_vec()
}

fn changed(bytes: &[u8], at: usize, new: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at..at + new.len()].copy_from_slice(new);
    out
}

fn directory_offset(file: &[u8]) -> usize {
    u32::from_le_bytes([file[4], file[5], file[6], file[7]]) as usize
}

pub fn headers_only_jpeg(width: u16, height: u16) -> Vec<u8> {
    let small = jpegs::grey(8, 8).encoded();
    let mut out = small.clone();
    let mut position = 2;
    while position + 4 <= out.len() {
        let marker = out[position + 1];
        let length = usize::from(u16::from_be_bytes([out[position + 2], out[position + 3]]));
        if marker == 0xc0 {
            out[position + 5..position + 7].copy_from_slice(&height.to_be_bytes());
            out[position + 7..position + 9].copy_from_slice(&width.to_be_bytes());
        }
        if marker == 0xda {
            out.truncate(position + 2 + length + 20);
            return out;
        }
        position += 2 + length;
    }
    out
}

pub fn tiff_fixtures() -> BTreeMap<&'static str, Vec<u8>> {
    let rgb = rgb8(96, 64);
    let grey = grey8(96, 64);
    let raw_rgb = rgb.raw_chunks()[0].clone();
    let lzw_strip = lzw(&raw_rgb);
    let deflate_strip = deflated(&raw_rgb);
    let packbits_strip = packbits(&raw_rgb);
    let group_4 = group_4_picture(96, 64, WHITE_IS_ZERO);
    let group_4_data = group_4.encoded_chunks()[0].clone();
    let colour_jpeg = jpegs::colour(96, 64, (2, 2));
    let grey_jpeg = jpegs::grey(96, 64);
    let plain = rgb.encoded();
    let ifd = directory_offset(&plain);
    let mut fixtures: Vec<(&'static str, Vec<u8>)> = vec![
        ("tiff-rgb8-96x64-le.tif", plain.clone()),
        ("tiff-rgb8-96x64-be.tif", rgb.clone().big_endian().encoded()),
        (
            "tiff-rgba8-96x64-le.tif",
            picture(96, 64, RGB, 4, 8).encoded(),
        ),
        (
            "tiff-rgba8-96x64-be.tif",
            picture(96, 64, RGB, 4, 8).big_endian().encoded(),
        ),
        ("tiff-grey8-96x64-le.tif", grey.encoded()),
        (
            "tiff-grey8-96x64-be.tif",
            grey.clone().big_endian().encoded(),
        ),
        (
            "tiff-grey8-white-is-zero-96x64.tif",
            picture(96, 64, WHITE_IS_ZERO, 1, 8).encoded(),
        ),
        (
            "tiff-grey1-96x64.tif",
            picture(96, 64, BLACK_IS_ZERO, 1, 1).encoded(),
        ),
        (
            "tiff-grey1-white-is-zero-96x64.tif",
            picture(96, 64, WHITE_IS_ZERO, 1, 1).encoded(),
        ),
        (
            "tiff-grey1-odd-37x23.tif",
            picture(37, 23, BLACK_IS_ZERO, 1, 1).encoded(),
        ),
        (
            "tiff-grey1-odd-white-is-zero-be-37x23.tif",
            picture(37, 23, WHITE_IS_ZERO, 1, 1).big_endian().encoded(),
        ),
        (
            "tiff-grey16-40x9-le.tif",
            picture(40, 9, BLACK_IS_ZERO, 1, 16).encoded(),
        ),
        (
            "tiff-grey16-40x9-be.tif",
            picture(40, 9, BLACK_IS_ZERO, 1, 16).big_endian().encoded(),
        ),
        (
            "tiff-grey16-white-is-zero-96x64.tif",
            picture(96, 64, WHITE_IS_ZERO, 1, 16).encoded(),
        ),
        (
            "tiff-rgb16-30x11-le.tif",
            picture(30, 11, RGB, 3, 16).encoded(),
        ),
        (
            "tiff-rgb16-96x64-be.tif",
            picture(96, 64, RGB, 3, 16).big_endian().encoded(),
        ),
        (
            "tiff-rgba16-96x64-le.tif",
            picture(96, 64, RGB, 4, 16).encoded(),
        ),
        (
            "tiff-cmyk8-40x10-le.tif",
            picture(40, 10, SEPARATED, 4, 8).encoded(),
        ),
        (
            "tiff-cmyk8-96x64-be.tif",
            picture(96, 64, SEPARATED, 4, 8).big_endian().encoded(),
        ),
        (
            "tiff-cmyk16-30x10-le.tif",
            picture(30, 10, SEPARATED, 4, 16).encoded(),
        ),
        (
            "tiff-cmyk16-96x64-be.tif",
            picture(96, 64, SEPARATED, 4, 16).big_endian().encoded(),
        ),
        (
            "tiff-rgb-float32-30x9-le.tif",
            rgb_float(30, 9, 3).encoded(),
        ),
        (
            "tiff-rgb-float32-96x64-be.tif",
            rgb_float(96, 64, 3).big_endian().encoded(),
        ),
        (
            "tiff-rgba-float32-96x64-le.tif",
            rgb_float(96, 64, 4).encoded(),
        ),
        (
            "tiff-rgb32-unsigned-without-sample-format-le.tif",
            picture(96, 64, RGB, 3, 32).encoded(),
        ),
        (
            "tiff-rgb32-unsigned-without-sample-format-be.tif",
            picture(12, 7, RGB, 3, 32).big_endian().encoded(),
        ),
        ("tiff-rgb8-1x1.tif", rgb8(1, 1).encoded()),
        ("tiff-rgb8-7x5.tif", rgb8(7, 5).encoded()),
        ("tiff-rgb8-32x32.tif", rgb8(32, 32).encoded()),
        ("tiff-grey8-1x200.tif", grey8(1, 200).encoded()),
        ("tiff-grey8-200x1.tif", grey8(200, 1).encoded()),
        (
            "tiff-rgb8-deflate-1000x700.tif",
            rgb8(1000, 700)
                .rows_per_strip(16)
                .compressed(DEFLATE)
                .encoded(),
        ),
        (
            "tiff-rgb8-packbits-96x64.tif",
            rgb.clone().compressed(PACKBITS).encoded(),
        ),
        (
            "tiff-rgb8-lzw-96x64.tif",
            rgb.clone().compressed(LZW).encoded(),
        ),
        (
            "tiff-rgb8-deflate-96x64.tif",
            rgb.clone().compressed(DEFLATE).encoded(),
        ),
        (
            "tiff-rgb8-old-deflate-96x64.tif",
            rgb.clone().compressed(OLD_DEFLATE).encoded(),
        ),
        (
            "tiff-rgb8-packbits-strips-of-16.tif",
            rgb.clone()
                .compressed(PACKBITS)
                .rows_per_strip(16)
                .encoded(),
        ),
        (
            "tiff-rgb8-lzw-strips-of-16-be.tif",
            rgb.clone()
                .compressed(LZW)
                .rows_per_strip(16)
                .big_endian()
                .encoded(),
        ),
        (
            "tiff-rgb8-deflate-strips-of-16.tif",
            rgb.clone().compressed(DEFLATE).rows_per_strip(16).encoded(),
        ),
        (
            "tiff-rgb8-lzw-predictor-2.tif",
            rgb.clone().compressed(LZW).predicted(2).encoded(),
        ),
        (
            "tiff-grey16-deflate-predictor-2-be.tif",
            picture(96, 64, BLACK_IS_ZERO, 1, 16)
                .compressed(DEFLATE)
                .predicted(2)
                .big_endian()
                .encoded(),
        ),
        (
            "tiff-rgb-float32-predictor-2-le.tif",
            rgb_float(30, 9, 3).predicted(2).encoded(),
        ),
        (
            "tiff-rgb-float32-deflate-predictor-3-le.tif",
            rgb_float(96, 64, 3)
                .compressed(DEFLATE)
                .predicted(3)
                .encoded(),
        ),
        (
            "tiff-rgb-float32-predictor-3-be.tif",
            rgb_float(30, 9, 3).predicted(3).big_endian().encoded(),
        ),
        (
            "tiff-rgb-float32-tiles-predictor-3-padded.tif",
            rgb_float(37, 23, 3).predicted(3).tiled(16, 16).encoded(),
        ),
        (
            "tiff-rgb8-strips-of-1.tif",
            rgb.clone().rows_per_strip(1).encoded(),
        ),
        (
            "tiff-rgb8-strips-of-7.tif",
            rgb.clone().rows_per_strip(7).encoded(),
        ),
        (
            "tiff-rgb8-rows-per-strip-largest.tif",
            rgb.clone().rows_per_strip(u32::MAX).encoded(),
        ),
        (
            "tiff-rgb8-rows-per-strip-absent.tif",
            rgb.clone().without_rows_per_strip().encoded(),
        ),
        (
            "tiff-rgb8-tiles-16-cropped-37x23.tif",
            rgb8(37, 23).tiled(16, 16).encoded(),
        ),
        (
            "tiff-rgb8-tiles-lzw-16-cropped-37x23.tif",
            rgb8(37, 23).tiled(16, 16).compressed(LZW).encoded(),
        ),
        (
            "tiff-rgb8-tile-larger-than-picture.tif",
            rgb8(37, 23).tiled(64, 48).compressed(DEFLATE).encoded(),
        ),
        (
            "tiff-grey1-tiles-aligned-40x20.tif",
            picture(40, 20, BLACK_IS_ZERO, 1, 1).tiled(16, 16).encoded(),
        ),
        (
            "tiff-grey1-tile-misaligned-one-across.tif",
            picture(12, 20, BLACK_IS_ZERO, 1, 1).tiled(12, 16).encoded(),
        ),
        (
            "tiff-grey1-tiles-misaligned.tif",
            picture(40, 20, BLACK_IS_ZERO, 1, 1).tiled(20, 16).encoded(),
        ),
        (
            "tiff-directory-before-its-data.tif",
            rgb.clone().directory_before_its_data().encoded(),
        ),
        (
            "tiff-orientation-ignored.tif",
            rgb.clone().with(entry(ORIENTATION, SHORT, &[6])).encoded(),
        ),
        (
            "tiff-extra-samples-associated.tif",
            picture(96, 64, RGB, 4, 8)
                .with(entry(EXTRA_SAMPLES, SHORT, &[1]))
                .encoded(),
        ),
        (
            "tiff-dimensions-short.tif",
            Tiff {
                dimensions_type: SHORT,
                ..rgb.clone()
            }
            .encoded(),
        ),
        (
            "tiff-strip-offsets-short.tif",
            Tiff {
                offsets_type: SHORT,
                ..rgb.clone().rows_per_strip(16)
            }
            .encoded(),
        ),
        (
            "tiff-sample-format-one-value.tif",
            rgb.clone().with_sample_format(&[1]).encoded(),
        ),
        (
            "tiff-next-directory-garbage.tif",
            rgb.clone().next(NextDirectory::At(0xdead_beef)).encoded(),
        ),
        (
            "tiff-followed-by-other-bytes.tif",
            [plain.clone(), vec![0x5a; 1000]].concat(),
        ),
        ("tiff-strips-reversed.tif", {
            let tiff = rgb.clone().rows_per_strip(16);
            let mut chunks = tiff.encoded_chunks();
            chunks.reverse();
            let strip = (16 * 96 * 3) as u64;
            tiff.with_chunk_data(chunks)
                .with_offsets(&[8 + 3 * strip, 8 + 2 * strip, 8 + strip, 8])
                .encoded()
        }),
        (
            "tiff-strips-sharing-one-offset.tif",
            strips_sharing_one_chunk(96, 64, LZW, &lzw(&grey8(96, 1).raw_chunks()[0])).encoded(),
        ),
        (
            "tiff-jpeg-grey-96x64.tif",
            jpeg_picture(BLACK_IS_ZERO, 1, &grey_jpeg).encoded(),
        ),
        (
            "tiff-jpeg-ycbcr-in-rgb-96x64.tif",
            jpeg_picture(RGB, 3, &colour_jpeg).encoded(),
        ),
        (
            "tiff-jpeg-rgb-adobe-96x64.tif",
            jpeg_picture(
                RGB,
                3,
                &jpegs::Jpeg {
                    adobe_transform: Some(0),
                    ..jpegs::colour(96, 64, (1, 1))
                },
            )
            .encoded(),
        ),
        (
            "tiff-jpeg-cmyk-96x64.tif",
            jpeg_picture(SEPARATED, 4, &jpegs::four_components(96, 64, None)).encoded(),
        ),
        (
            "tiff-jpeg-progressive-96x64.tif",
            jpeg_picture(BLACK_IS_ZERO, 1, &jpegs::grey(96, 64).progressive(0)).encoded(),
        ),
        (
            "tiff-jpeg-tables-strips-of-16.tif",
            jpeg_with_tables(96, 64, 16).encoded(),
        ),
        ("tiff-jpeg-tables-tiles.tif", {
            let tiles: Vec<Vec<u8>> = (0..4)
                .map(|pattern| {
                    jpegs::Jpeg {
                        pattern,
                        ..jpegs::grey(48, 32)
                    }
                    .encoded()
                })
                .collect();
            let tables = jpeg_split(&tiles[0]).0;
            grey8(96, 64)
                .compressed(JPEG)
                .tiled(48, 32)
                .with_chunk_data(tiles.iter().map(|tile| jpeg_split(tile).1).collect())
                .with(bytes_entry(JPEG_TABLES, UNDEFINED, &tables))
                .encoded()
        }),
        (
            "tiff-jpeg-wider-than-strip.tif",
            jpeg_picture(BLACK_IS_ZERO, 1, &grey_jpeg)
                .with_chunk_data(vec![jpegs::grey(128, 64).encoded()])
                .encoded(),
        ),
        (
            "tiff-jpeg-grey-in-rgb.tif",
            jpeg_picture(RGB, 3, &jpegs::grey(96, 64))
                .with_chunk_data(vec![jpegs::grey(288, 64).encoded()])
                .encoded(),
        ),
        ("tiff-jpeg-cut-in-strip.tif", {
            let data = jpegs::grey(96, 64).encoded();
            jpeg_picture(BLACK_IS_ZERO, 1, &grey_jpeg)
                .with_chunk_data(vec![cut(&data, data.len() / 2)])
                .encoded()
        }),
        (
            "tiff-jpeg-headers-only-16384-wide.tif",
            jpeg_picture(BLACK_IS_ZERO, 1, &jpegs::grey(16, 1))
                .with_chunk_data(vec![headers_only_jpeg(16_384, 1)])
                .encoded(),
        ),
        (
            "tiff-jpeg-headers-only-16385-wide.tif",
            jpeg_picture(BLACK_IS_ZERO, 1, &jpegs::grey(16, 1))
                .with_chunk_data(vec![headers_only_jpeg(16_385, 1)])
                .encoded(),
        ),
        (
            "tiff-jpeg-narrower-than-strip.tif",
            jpeg_picture(BLACK_IS_ZERO, 1, &grey_jpeg)
                .with_chunk_data(vec![jpegs::grey(64, 64).encoded()])
                .encoded(),
        ),
        ("tiff-jpeg-tables-missing.tif", {
            let tiff = jpeg_with_tables(96, 64, 16);
            Tiff {
                entries_added: Vec::new(),
                ..tiff
            }
            .encoded()
        }),
        (
            "tiff-jpeg-not-jpeg.tif",
            jpeg_picture(BLACK_IS_ZERO, 1, &grey_jpeg)
                .with_chunk_data(vec![vec![0x42; 600]])
                .encoded(),
        ),
        (
            "tiff-jpeg-tables-byte-count-1.tif",
            jpeg_with_tables(96, 64, 64)
                .with_byte_counts(&[1])
                .encoded(),
        ),
        ("tiff-group-4-white-is-zero-96x64.tif", group_4.encoded()),
        (
            "tiff-group-4-black-is-zero-96x64.tif",
            group_4_picture(96, 64, BLACK_IS_ZERO).encoded(),
        ),
        (
            "tiff-group-4-cut.tif",
            group_4
                .clone()
                .with_chunk_data(vec![cut(&group_4_data, group_4_data.len() / 3)])
                .encoded(),
        ),
        (
            "tiff-group-4-end-only.tif",
            group_4
                .clone()
                .with_chunk_data(vec![vec![0x00, 0x10, 0x01]])
                .encoded(),
        ),
        (
            "tiff-group-4-corrupt.tif",
            group_4
                .clone()
                .with_chunk_data(vec![vec![0x00; 40]])
                .encoded(),
        ),
        (
            "tiff-group-4-rows-per-strip-65536.tif",
            group_4.clone().rows_per_strip(65_536).encoded(),
        ),
        (
            "tiff-palette.tif",
            picture(96, 64, PALETTE, 1, 8)
                .with(entry(COLOR_MAP, SHORT, &(0..768).collect::<Vec<u64>>()))
                .encoded(),
        ),
        ("tiff-ycbcr.tif", picture(96, 64, YCBCR, 3, 8).encoded()),
        ("tiff-cielab.tif", picture(96, 64, CIELAB, 3, 8).encoded()),
        ("tiff-mask.tif", picture(96, 64, MASK, 1, 1).encoded()),
        ("tiff-photometric-7.tif", picture(96, 64, 7, 3, 8).encoded()),
        (
            "tiff-planar-2-rgb.tif",
            rgb.clone()
                .with(entry(PLANAR_CONFIGURATION, SHORT, &[2]))
                .with_chunk_data(vec![grey.raw_chunks()[0].clone(); 3])
                .encoded(),
        ),
        (
            "tiff-planar-2-grey.tif",
            grey.clone()
                .with(entry(PLANAR_CONFIGURATION, SHORT, &[2]))
                .encoded(),
        ),
        (
            "tiff-compression-huffman.tif",
            grey.clone().compressed(HUFFMAN).encoded(),
        ),
        (
            "tiff-compression-group-3.tif",
            picture(96, 64, WHITE_IS_ZERO, 1, 1)
                .compressed(GROUP_3)
                .encoded(),
        ),
        (
            "tiff-compression-old-jpeg.tif",
            grey.clone().compressed(OLD_JPEG).encoded(),
        ),
        (
            "tiff-compression-zstd.tif",
            grey.clone().compressed(ZSTD).encoded(),
        ),
        (
            "tiff-compression-unknown.tif",
            grey.clone().compressed(12_345).encoded(),
        ),
        (
            "tiff-grey2.tif",
            picture(96, 64, BLACK_IS_ZERO, 1, 2).encoded(),
        ),
        (
            "tiff-grey4.tif",
            picture(96, 64, BLACK_IS_ZERO, 1, 4).encoded(),
        ),
        (
            "tiff-grey-alpha8.tif",
            picture(96, 64, BLACK_IS_ZERO, 2, 8).encoded(),
        ),
        (
            "tiff-grey32-unsigned.tif",
            picture(96, 64, BLACK_IS_ZERO, 1, 32).encoded(),
        ),
        ("tiff-rgb4.tif", picture(96, 64, RGB, 3, 4).encoded()),
        (
            "tiff-cmyk-alpha8.tif",
            picture(96, 64, SEPARATED, 5, 8).encoded(),
        ),
        (
            "tiff-rgb8-signed.tif",
            rgb.clone().with_sample_format(&[2, 2, 2]).encoded(),
        ),
        (
            "tiff-rgb32-unsigned-sample-format-1.tif",
            picture(12, 7, RGB, 3, 32)
                .with_sample_format(&[1, 1, 1])
                .encoded(),
        ),
        (
            "tiff-rgb-float16.tif",
            picture(12, 7, RGB, 3, 16)
                .with_sample_format(&[3, 3, 3])
                .encoded(),
        ),
        (
            "tiff-rgb-float64.tif",
            picture(12, 7, RGB, 3, 64)
                .with_sample_format(&[3, 3, 3])
                .encoded(),
        ),
        (
            "tiff-sample-formats-mixed.tif",
            rgb.clone().with_sample_format(&[1, 3, 1]).encoded(),
        ),
        (
            "tiff-bits-per-sample-mixed.tif",
            rgb.clone()
                .with(entry(BITS_PER_SAMPLE, SHORT, &[8, 8, 16]))
                .encoded(),
        ),
        (
            "tiff-grey1-predictor-2.tif",
            picture(96, 64, BLACK_IS_ZERO, 1, 1)
                .with(entry(PREDICTOR, SHORT, &[2]))
                .encoded(),
        ),
        (
            "tiff-rgb8-predictor-3.tif",
            rgb.clone().with(entry(PREDICTOR, SHORT, &[3])).encoded(),
        ),
        (
            "tiff-sample-format-count-0.tif",
            rgb.clone()
                .with(counted_entry(SAMPLE_FORMAT, SHORT, &[], 0))
                .encoded(),
        ),
        ("tiff-header-cut.tif", cut(&plain, 6)),
        ("tiff-header-only.tif", cut(&plain, 8)),
        (
            "tiff-directory-cut-in-entries.tif",
            cut(&plain, ifd + 2 + 12 * 4),
        ),
        (
            "tiff-directory-without-next-pointer.tif",
            cut(&plain, ifd + 2 + 12 * 9),
        ),
        (
            "tiff-directory-offset-past-end.tif",
            changed(&plain, 4, &0x00ff_ffff_u32.to_le_bytes()),
        ),
        (
            "tiff-directory-offset-zero.tif",
            changed(&plain, 4, &[0, 0, 0, 0]),
        ),
        (
            "tiff-directory-cycle.tif",
            rgb.clone().next(NextDirectory::Itself).encoded(),
        ),
        ("tiff-strip-cut.tif", {
            let whole = rgb.clone().directory_before_its_data().encoded();
            cut(&whole, whole.len() - raw_rgb.len() / 2)
        }),
        (
            "tiff-strip-offset-past-end.tif",
            rgb.clone().with_offsets(&[0x0100_0000]).encoded(),
        ),
        (
            "tiff-lzw-corrupt.tif",
            rgb.clone()
                .compressed(LZW)
                .with_chunk_data(vec![changed(&lzw_strip, 6, &[0xff, 0xff])])
                .encoded(),
        ),
        (
            "tiff-lzw-cut.tif",
            rgb.clone()
                .compressed(LZW)
                .with_chunk_data(vec![cut(&lzw_strip, lzw_strip.len() / 2)])
                .encoded(),
        ),
        (
            "tiff-lzw-without-end-code-full.tif",
            rgb.clone()
                .compressed(LZW)
                .with_chunk_data(vec![lzw_coded(&raw_rgb, false)])
                .encoded(),
        ),
        (
            "tiff-lzw-after-clear-codes.tif",
            rgb.clone()
                .compressed(LZW)
                .with_chunk_data(vec![[lzw_clear_codes(1_000), lzw_strip.clone()].concat()])
                .encoded(),
        ),
        (
            "tiff-packbits-cut.tif",
            rgb.clone()
                .compressed(PACKBITS)
                .with_chunk_data(vec![cut(&packbits_strip, packbits_strip.len() / 2)])
                .encoded(),
        ),
        (
            "tiff-packbits-after-no-ops.tif",
            rgb.clone()
                .compressed(PACKBITS)
                .with_chunk_data(vec![[vec![0x80; 1_000], packbits_strip.clone()].concat()])
                .encoded(),
        ),
        (
            "tiff-deflate-corrupt-header.tif",
            rgb.clone()
                .compressed(DEFLATE)
                .with_chunk_data(vec![changed(&deflate_strip, 0, &[0x78, 0x00])])
                .encoded(),
        ),
        (
            "tiff-deflate-cut.tif",
            rgb.clone()
                .compressed(DEFLATE)
                .with_chunk_data(vec![cut(&deflate_strip, deflate_strip.len() / 2)])
                .encoded(),
        ),
        ("tiff-deflate-adler-mismatch.tif", {
            let mut bad = deflate_strip.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0xff;
            rgb.clone()
                .compressed(DEFLATE)
                .with_chunk_data(vec![bad])
                .encoded()
        }),
        (
            "tiff-deflate-single-distance-code-of-length-2.tif",
            rgb8(12, 7)
                .compressed(DEFLATE)
                .with_chunk_data(vec![deflate_with_one_distance_code(
                    &rgb8(12, 7).raw_chunks()[0],
                    2,
                )])
                .encoded(),
        ),
        (
            "tiff-deflate-single-distance-code-of-length-1.tif",
            rgb8(12, 7)
                .compressed(DEFLATE)
                .with_chunk_data(vec![deflate_with_one_distance_code(
                    &rgb8(12, 7).raw_chunks()[0],
                    1,
                )])
                .encoded(),
        ),
        (
            "tiff-width-zero.tif",
            rgb.clone().with(entry(IMAGE_WIDTH, LONG, &[0])).encoded(),
        ),
        (
            "tiff-width-missing.tif",
            rgb.clone().without(IMAGE_WIDTH).encoded(),
        ),
        (
            "tiff-width-ascii.tif",
            rgb.clone()
                .with(bytes_entry(IMAGE_WIDTH, ASCII, b"96\0"))
                .encoded(),
        ),
        (
            "tiff-width-signed.tif",
            Tiff {
                dimensions_type: SLONG,
                ..rgb.clone()
            }
            .encoded(),
        ),
        (
            "tiff-samples-per-pixel-zero.tif",
            rgb.clone()
                .with(entry(SAMPLES_PER_PIXEL, SHORT, &[0]))
                .encoded(),
        ),
        (
            "tiff-bits-per-sample-zero.tif",
            rgb.clone()
                .with(entry(BITS_PER_SAMPLE, SHORT, &[0, 0, 0]))
                .encoded(),
        ),
        (
            "tiff-predictor-4.tif",
            rgb.clone().with(entry(PREDICTOR, SHORT, &[4])).encoded(),
        ),
        (
            "tiff-planar-3.tif",
            rgb.clone()
                .with(entry(PLANAR_CONFIGURATION, SHORT, &[3]))
                .encoded(),
        ),
        (
            "tiff-strip-offsets-missing.tif",
            rgb.clone().without(STRIP_OFFSETS).encoded(),
        ),
        (
            "tiff-strip-count-mismatch.tif",
            rgb.clone()
                .rows_per_strip(16)
                .with_offsets(&[8, 8, 8])
                .with_byte_counts(&[1, 1, 1])
                .encoded(),
        ),
        (
            "tiff-rows-per-strip-zero.tif",
            rgb.clone().rows_per_strip(0).encoded(),
        ),
        (
            "tiff-tile-width-zero.tif",
            rgb8(37, 23)
                .tiled(16, 16)
                .with(entry(TILE_WIDTH, LONG, &[0]))
                .encoded(),
        ),
        (
            "tiff-strip-and-tile-tags.tif",
            rgb.clone().with(entry(TILE_OFFSETS, LONG, &[8])).encoded(),
        ),
        (
            "tiff-duplicate-width-last-wins.tif",
            rgb.clone()
                .with(entry(IMAGE_WIDTH, LONG, &[50]))
                .appended(entry(IMAGE_WIDTH, LONG, &[96]))
                .encoded(),
        ),
        (
            "tiff-bound-grey8-at-256-mib.tif",
            declared(16_384, 16_384, BLACK_IS_ZERO, 1, 8, 0).encoded(),
        ),
        (
            "tiff-bound-grey8-past-256-mib.tif",
            declared(16_384, 16_385, BLACK_IS_ZERO, 1, 8, 0).encoded(),
        ),
        (
            "tiff-bound-rgb8-under-the-reserve-past-tiff.tif",
            declared(10_000, 10_000, RGB, 3, 8, 0).encoded(),
        ),
        (
            "tiff-bound-rgb8-past-the-reserve.tif",
            declared(13_400, 13_400, RGB, 3, 8, 0).encoded(),
        ),
        (
            "tiff-bound-grey1-at.tif",
            declared(65_536, 7_281, BLACK_IS_ZERO, 1, 1, 0).encoded(),
        ),
        (
            "tiff-bound-grey1-past.tif",
            declared(65_536, 7_282, BLACK_IS_ZERO, 1, 1, 0).encoded(),
        ),
        (
            "tiff-bound-cmyk8-at.tif",
            declared(16_384, 4_681, SEPARATED, 4, 8, 0).encoded(),
        ),
        (
            "tiff-bound-cmyk8-past.tif",
            declared(16_384, 4_682, SEPARATED, 4, 8, 0).encoded(),
        ),
        (
            "tiff-bound-rgb-float32-at.tif",
            declared(16_384, 1_365, RGB, 3, 32, 0)
                .with_sample_format(&[3, 3, 3])
                .encoded(),
        ),
        (
            "tiff-bound-rgb-float32-past.tif",
            declared(16_384, 1_366, RGB, 3, 32, 0)
                .with_sample_format(&[3, 3, 3])
                .encoded(),
        ),
        (
            "tiff-bound-byte-count-at.tif",
            declared(16_384, 16_383, BLACK_IS_ZERO, 1, 8, 32_768).encoded(),
        ),
        (
            "tiff-bound-byte-count-past.tif",
            declared(16_384, 16_383, BLACK_IS_ZERO, 1, 8, 32_769).encoded(),
        ),
        (
            VALUE_LIST_AT_THE_BOUND,
            rgb.clone()
                .with(counted_entry(
                    STRIP_OFFSETS,
                    LONG,
                    &[0; 8],
                    VALUE_LIST_BOUND,
                ))
                .encoded(),
        ),
        (
            "tiff-bound-value-list-past.tif",
            rgb.clone()
                .with(counted_entry(
                    STRIP_OFFSETS,
                    LONG,
                    &[0; 8],
                    VALUE_LIST_BOUND + 1,
                ))
                .encoded(),
        ),
    ];
    fixtures.push(("tiff-two-pages-first-fingerprinted.tif", {
        let mut file = plain.clone();
        let (second, second_ifd) = rgb8(96, 64).seeded(40).placed_at(file.len());
        let entries = usize::from(u16::from_le_bytes([file[ifd], file[ifd + 1]]));
        let next_at = ifd + 2 + 12 * entries;
        file[next_at..next_at + 4].copy_from_slice(&(second_ifd as u32).to_le_bytes());
        file.extend(second);
        file
    }));
    fixtures.into_iter().collect()
}

pub use super::jpegs::Expected;

pub const STUDY_TIFF: &str = "tiff-rgb8-96x64-le.tif";
pub const STUDY_TIFF_FINGERPRINT: &str = "a9aca9aca9fca903";
pub const DEFLATE_TABLE_THE_INFLATER_REFUSES: &str =
    "tiff-deflate-single-distance-code-of-length-2.tif";

pub const VALUE_LIST_AT_THE_BOUND: &str = "tiff-bound-value-list-at.tif";

pub const TIFF_REFERENCE: [(&str, &str, Expected); 163] = [
    (
        "tiff-bits-per-sample-mixed.tif",
        "6d290fb7b1baccf5d0feb7108693635cf7f2dd1f4fd8ea65609ba7119316694e",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-bits-per-sample-zero.tif",
        "4e1bd4f058d81c043c00b0f3a9a25218b5b9bca7bbcd44a78bca61fec6009539",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-bound-byte-count-at.tif",
        "82ca30bcf84334879373dad8298ac916322e470d4cd8b0d91187dcfd0ff8b3ba",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-bound-byte-count-past.tif",
        "6aa9e9bbaaba5ca01a64f3feacd38d200a29141fd2e7d0c9855fb0fa4c745b1e",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-bound-cmyk8-at.tif",
        "cb3b156dd5c497a9d2940dfd77876c9dac4db3f9f4513d7ef56b9ac528d88349",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-bound-cmyk8-past.tif",
        "f6b2e6fdd548a312ca892ff0cf5b1ee03816b189a844aa5052de5c2c396e09bc",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-bound-grey1-at.tif",
        "f563a9f0d2617ce7f657580c7effdfaf086c607c5fe44c5308239e6d7f135fbb",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-bound-grey1-past.tif",
        "a65b010bae76a3e32ea0bdc53428b2dafc232b3ba5d5fd15590b85567df5f80c",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-bound-grey8-at-256-mib.tif",
        "2f867135d284457c0afeb46524c4946bbbc4ab238e9a8e2746080429379aed15",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-bound-grey8-past-256-mib.tif",
        "6dc93fa31edf7106fbeff3c486099fe04ef3185775c9690bba4a4c993c4baa78",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-bound-rgb-float32-at.tif",
        "e7679106ad94ce62f275f3f126dfa6e15ad1b6c42121ef749d26d4b77f2c5c9f",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-bound-rgb-float32-past.tif",
        "c28d5e3772c94442a5c75a53f1f539bfbb2f18cbcdf0ad6ad77ebe7f45b71f7f",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-bound-rgb8-past-the-reserve.tif",
        "7f1a662b746ff4fc41daf5b9b5e40a2b6e82cbaad08131e0fa8276ec93f7115e",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-bound-rgb8-under-the-reserve-past-tiff.tif",
        "60cddb254f047ca521e341a74727e0a1457dddbdd37fe7d73fe6ff2ef43f957d",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        VALUE_LIST_AT_THE_BOUND,
        "da0194b2559b7bbfe1391a6f00d902cb339bbb5027d0d8c87dfa518451eb9de3",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-bound-value-list-past.tif",
        "67422637bc2f699e6088e27770717c1cc34d7bd3c7fda7101fdaa90847bd8c4a",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-cielab.tif",
        "42ecde02c80cc76ae4ba019e1e3cdc2138a2bf6f8b9b670427d3bfc56b485ada",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-cmyk-alpha8.tif",
        "1e053a32cd3f30ffde7626ce7ac4ec431da28a412355efcfb56e9021df6ea9c2",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-cmyk16-30x10-le.tif",
        "630391e058c8c764b1f253d3391f29adc8e306f1ad2c847a039f8ee2a88d6f53",
        Expected::Fingerprint(0xfb0f_25e0_a4d2_a716),
    ),
    (
        "tiff-cmyk16-96x64-be.tif",
        "d224f6bc22d40f2ef663c86de6e478bdeb4fe2b88bd1b93b42858a9fb35502da",
        Expected::Fingerprint(0x88aa_4caa_55aa_f7aa),
    ),
    (
        "tiff-cmyk8-40x10-le.tif",
        "0a7866d37b5364bea0bc0c94944fc0574b3503b5587f819929d6135bdd0e3df9",
        Expected::Fingerprint(0x9e35_ec50_e91b_71a2),
    ),
    (
        "tiff-cmyk8-96x64-be.tif",
        "79643494ec1f67f406d227d4362d3afd0abea0ebc6c5f91a3fb7f1f2c9923105",
        Expected::Fingerprint(0xd3e9_53f9_03a9_0356),
    ),
    (
        "tiff-compression-group-3.tif",
        "61f60bbb95868cec01af4d9354bda5b95e5f2536fd9198773024b9a80b873ac3",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-compression-huffman.tif",
        "c4e603b7fd981a5b8b4df8d8b67d833ebda116125ec0b6217ccc1a4f3e15e05c",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-compression-old-jpeg.tif",
        "d2112956cd0c595adc743d03c033848e70786080e238b43fff7cc3ffe42804bf",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-compression-unknown.tif",
        "c7ff1c9ed5973f3352663f8763a6c9e6c282d68c0c58848e096989a5e33b955f",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-compression-zstd.tif",
        "1981a4cdab7a133793e4f0992ed777fc0a9a05200045d76c9e765086e271590c",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-deflate-adler-mismatch.tif",
        "ef568e018e50c7c982d832be773e90a1141b2af05eb8e81ff1152af2a3e427ba",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-deflate-corrupt-header.tif",
        "0ed271f65faec9fd619412aafabf57ad489e20c72b356279a1fba2fdc7ec4858",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-deflate-cut.tif",
        "cdc63066c0fec09f1159148394fa6edca03dbb313adfb712adb1dbff020b7775",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-deflate-single-distance-code-of-length-1.tif",
        "9309556b5075cb2dfda5de60686adb7af67e20d063c0d45d70fb6745940972c9",
        Expected::Fingerprint(0x8254_df35_8b56_29e5),
    ),
    (
        "tiff-deflate-single-distance-code-of-length-2.tif",
        "e4ef8b762f208ef2b766cc515a6028f94a5c30d95c2728cc94698ccb6e02b26e",
        Expected::Fingerprint(0x8254_df35_8b56_29e5),
    ),
    (
        "tiff-dimensions-short.tif",
        "29d3bfa377dbd676a265dbc63bd503ed6196680b90802e5533237185efbd6ca4",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-directory-before-its-data.tif",
        "0af33d6bdef6a1c89d4b3426bb41e5b9a14ceaecfbc18c4223c35f60c3d8a5ef",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-directory-cut-in-entries.tif",
        "2370766bd8945f832be54103bf8c679b2c54de4685e98cff5a43884a27627dc9",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-directory-cycle.tif",
        "bd20352f4a07fd009b68c2242c8c8b6b7565144da33935845ebc772f1a93c826",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-directory-offset-past-end.tif",
        "1addd19f452fd173e67b3814a8da6009f3c59f2ba91183ecfe4589c550a90a0e",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-directory-offset-zero.tif",
        "1c11bd522921d284fed455f831aaee839122fd5d23d3801cf32a45ef32937152",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-directory-without-next-pointer.tif",
        "ac6c63acfb25b6e7116a79ad779b9a7931cde06420f054ce334e54cc6a1264a1",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-duplicate-width-last-wins.tif",
        "95889e31b24c1544b52052dbd7c779797ecb6c3db70b985a6224ec16f828007f",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-extra-samples-associated.tif",
        "5eae3b0da3270fa818b1a1e20f4b3783bf24f628ca42fc42660ea19f942dcaa1",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-followed-by-other-bytes.tif",
        "cc2a2edc10f71a127077d719f60d07c0085cfa81d80c3a0246e29f39068f37ce",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-grey-alpha8.tif",
        "c26a48b3a915cbc87c60c0f36186a115a6b2729977ae236f40132010a5e4a525",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-grey1-96x64.tif",
        "0211890618f08dcfabd6fd19f834e091ef5862bf41b439f4dddb2171f74fb01f",
        Expected::Fingerprint(0x8000_0000_0000_0000),
    ),
    (
        "tiff-grey1-odd-37x23.tif",
        "7128baf548419691e25b3ba02c9a84695bdae89549c93bce3dc7e998b26804e5",
        Expected::Fingerprint(0xbaba_aaaa_baaa_ba00),
    ),
    (
        "tiff-grey1-odd-white-is-zero-be-37x23.tif",
        "aec7c3eb9a53e5b752e9e2c6b54d729b6346b082fedb525c1ab9bce2b556478e",
        Expected::Fingerprint(0xc145_5555_4555_45ff),
    ),
    (
        "tiff-grey1-predictor-2.tif",
        "b95b090feb4719fd2c2f49493ae752e4d72fae80c7e583acfdf54780a4036d1b",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-grey1-tile-misaligned-one-across.tif",
        "0997238e613bdda21eb0bf660a896eff1995ecf2e6a7cfb2e43b5baa715faac5",
        Expected::Fingerprint(0x8005_0005_0005_0005),
    ),
    (
        "tiff-grey1-tiles-aligned-40x20.tif",
        "e1d72c61d658da4d682d66a785d72384ac0a7985c4bfa3fdee3f3c7cc5edf056",
        Expected::Fingerprint(0xff00_ff00_ff00_ff00),
    ),
    (
        "tiff-grey1-tiles-misaligned.tif",
        "15064e09a92566f341b4cbb12f67240fe706d493bce4a2729dc19cc84a189830",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-grey1-white-is-zero-96x64.tif",
        "a0ad559662640d18df4984bea9d62afe1c9e59e72f3c6c3a61787456515173a9",
        Expected::Fingerprint(0x8055_0055_0055_0055),
    ),
    (
        "tiff-grey16-40x9-be.tif",
        "5b65ba381df5aaeb1986e989862bb0bc940e3f6170fb002f8bc6bb263f9bac09",
        Expected::Fingerprint(0x83a9_7d26_dc1e_66a1),
    ),
    (
        "tiff-grey16-40x9-le.tif",
        "823caba5642e71e61533fafaa3fb6bf51c8fa33b3f9904c41cc052e06cd32b67",
        Expected::Fingerprint(0x83a9_7d26_dc1e_66a1),
    ),
    (
        "tiff-grey16-deflate-predictor-2-be.tif",
        "08bb6dcc9b71eccf6018fcc2b94a80a22dc1874f51731e0f6dc0dbc9a78bfd9f",
        Expected::Fingerprint(0x80dd_51f5_0b57_5555),
    ),
    (
        "tiff-grey16-white-is-zero-96x64.tif",
        "b229d5e99e6c3f1ee7716061f6e17be9c525e7c40ce7485167baf9f2c9f80613",
        Expected::Fingerprint(0xff22_a60a_f4a8_aaaa),
    ),
    (
        "tiff-grey2.tif",
        "ab290cff172cd4171b6df7356b10b55f3c8fce758ccae9707d304362fb390e84",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-grey32-unsigned.tif",
        "9f92ceec07bf666cf3fafa0408ccbc5f33a1215c42a73654c007a68ca2a92168",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-grey4.tif",
        "fa5f8c643d9bcaa3a73ad3c27dbf8e679d8c6dd1e9c4f358a675988e5dc347cf",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-grey8-1x200.tif",
        "d079a6fb5ee11926e6ce844ba0c88f914498292d25b9ea58376969e7cf8705d4",
        Expected::Fingerprint(0x8000_0000_0000_0000),
    ),
    (
        "tiff-grey8-200x1.tif",
        "83f2ad55dab8b678c39c506e999cae557dad1e95c3448e150071f73c54afcd1b",
        Expected::Fingerprint(0x8000_0000_0000_0000),
    ),
    (
        "tiff-grey8-96x64-be.tif",
        "a04148101b00e963e2b094e7ff895621bc64c4919a104bbdaee6fbb141fffbbb",
        Expected::Fingerprint(0xd3f9_43f9_03a9_0356),
    ),
    (
        "tiff-grey8-96x64-le.tif",
        "8e69a71ea140b58578ca54ab76c73b081ad6afec97394ca0796095e016345957",
        Expected::Fingerprint(0xd3f9_43f9_03a9_0356),
    ),
    (
        "tiff-grey8-white-is-zero-96x64.tif",
        "2eb046ffcd2dfe3606c7eda734e8456d1658e3d0da298d92228473c9e077f17c",
        Expected::Fingerprint(0xac06_ac06_fc56_fca9),
    ),
    (
        "tiff-group-4-black-is-zero-96x64.tif",
        "a631f7dc087cd8711ef234f43daa36f0f2830f258cd49f1022f826d330009819",
        Expected::Fingerprint(0x80aa_7faa_f355_a055),
    ),
    (
        "tiff-group-4-corrupt.tif",
        "03c01d5e762d02fb8ddb6954128b4b59032fb57fa1ecc0049a2f594e82c582b1",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-group-4-cut.tif",
        "2d4a852ee0341fd094857a179353a5e4c8174460ed7ed1e5cd2afa4305e068ca",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-group-4-end-only.tif",
        "4cdd90f2040ca2a6680f55d278ab70a427fb127e9c683dc602dfcb0b02962a7e",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-group-4-rows-per-strip-65536.tif",
        "79b2390151639195d196d4e603d0dc1307f123b565a89fecfdded44fae7778e0",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-group-4-white-is-zero-96x64.tif",
        "02a7b7174f59e454f31da0813f92009a1ae39ef0e95b1c14c1e3e836b773bdc3",
        Expected::Fingerprint(0xff55_8055_04aa_5faa),
    ),
    (
        "tiff-header-cut.tif",
        "a17effe978b99b4b61091b9daf145c479249bd46f25563ff35f82fa377c9ca08",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-header-only.tif",
        "a2eeb48d7fa04e678dbca94062634f61e3193382294582979c0195f2cb747d4c",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-jpeg-cmyk-96x64.tif",
        "59396759d00ebfeb455272e6fd4befdc0055679b828d8290851c657f8bcc992b",
        Expected::Fingerprint(0xd505_ad7d_01da_f560),
    ),
    (
        "tiff-jpeg-cut-in-strip.tif",
        "40899a533320c571a33903f7c40ba2df8ae9c55d6252d7e31fd95dda68cd9ca4",
        Expected::Fingerprint(0x8707_266e_eeaa_8a8e),
    ),
    (
        "tiff-jpeg-grey-96x64.tif",
        "bd85dd54c3a329ecd1e8b08cc5b09d47df895f64f85afc4aedce0c8aa7dd4884",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "tiff-jpeg-grey-in-rgb.tif",
        "e55717253a468312c7c1f9d257d895292435af4384f19a3265c2fd29f7176666",
        Expected::Fingerprint(0x8700_53af_cb69_ee54),
    ),
    (
        "tiff-jpeg-headers-only-16384-wide.tif",
        "b026a9b60058552c613fbc592c9e092bfdbe153afdc82927ffa7bd2b7abd7546",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-jpeg-headers-only-16385-wide.tif",
        "4e0354d4902cb05ba4a07e4a7b5a0a058e1817862cd78fe682b4fe238896f843",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-jpeg-narrower-than-strip.tif",
        "e20bbe066636e08b3b5b2c1264cf95c2dacfd7e4104ba5e6ba31dd110e64b6e9",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-jpeg-not-jpeg.tif",
        "377a9f61fdfd3eda557227aad54bcbddb6bea915d012e6dc4445fd0535c66c5b",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-jpeg-progressive-96x64.tif",
        "0011ab5674864706c9c184bd6609b8fb632af274039d7732bf6cc85f5412ee5f",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "tiff-jpeg-rgb-adobe-96x64.tif",
        "099daebf0a08578869b768c6ed1d064798cf94060507cf168052576519332c2f",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-jpeg-tables-byte-count-1.tif",
        "e97257c7735cc8390d5429f922699e49273344f0ebb86d2fbfd0522102fa2ecc",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-jpeg-tables-missing.tif",
        "06e993191f3f1c6ff5babee62df13ce962eae60a514d331e686b0907cbba4d0e",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-jpeg-tables-strips-of-16.tif",
        "72bf203bffa2d18ed8213e756388f57766610778013f7e8f93ca1e8d0d3fad17",
        Expected::Fingerprint(0x9207_2cba_a89e_ee4b),
    ),
    (
        "tiff-jpeg-tables-tiles.tif",
        "88ca57b9949ac38b445c5e313ff035ba965881ff34be1fe8058c8738a36d9158",
        Expected::Fingerprint(0xc106_ac69_e9bc_94ed),
    ),
    (
        "tiff-jpeg-wider-than-strip.tif",
        "fc212c5151c984dbe7ca74ef55900ac426dd5b3d8043a4a8d1af3419652b6446",
        Expected::Fingerprint(0xa12b_01f1_aefe_5529),
    ),
    (
        "tiff-jpeg-ycbcr-in-rgb-96x64.tif",
        "783c6e68eddc529a1177f45dcb8981fec3f3ec4854c80c6ad7d68082cac87d7b",
        Expected::Fingerprint(0xecc6_2c71_b88e_c23e),
    ),
    (
        "tiff-lzw-after-clear-codes.tif",
        "3ba3762db8c6e505e5f71cc98f6e92657a2d857e353033b891e6d9847c201a4c",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-lzw-corrupt.tif",
        "51d6a7f652a8e67f4f5342dc0668be3c6d49922dfb601c796a542a67e8ace2f6",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-lzw-cut.tif",
        "4a2e0729789fb97b23a9efff00b525c63c380a05f538b2b99f22ed2adf5618d0",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-lzw-without-end-code-full.tif",
        "6a248fbd268b985a85d88b81d68453a57c7a5ba3f740bd9c6e754a072b261029",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-mask.tif",
        "7eb051e25f157f904f42d0ea04a89c523d3e49d75275158c81332f0ad5c71dec",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-next-directory-garbage.tif",
        "e63b8125e5c7f37497117a73376e8e83099fedfe4e1b0d78ece8013ef892bfd3",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-orientation-ignored.tif",
        "dce4a2a15b33d079c20ba580dd0c05cd1884a1fe31297eb85e8c3f159497fc65",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-packbits-after-no-ops.tif",
        "46d1828674f1e1069ac1558567a749300f6fb2b5919e729f3b09bab1acdf721c",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-packbits-cut.tif",
        "cd19dda63ba4f75e0ba0daacaffe599f9cae98c30125f6a97d76945af50647a8",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-palette.tif",
        "6013f1d2943dba2e7cd64581f204f109cf49e7051ed97c5b392ad630493e2406",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-photometric-7.tif",
        "c9428766486ad4a8a579608849f55825829af6c26747da64cb4bfda429d45e53",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-planar-2-grey.tif",
        "339c167636d2a037f2654f8935d2976225cab35fd880a9e4ff6a952ad765e092",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-planar-2-rgb.tif",
        "7963b93ecb57dc2eab9f28cd4114b176210bd48b0fb83c13109d04b0000b61c4",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-planar-3.tif",
        "29160e11019f4ad7f542811fec488ebf11d4c35ddf819c448631addf09908644",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-predictor-4.tif",
        "3de8949f4f19e03fe4ecdc661256911bb5e82e427d0136f6b53177a43de24d2b",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-rgb-float16.tif",
        "df5a52d45b8b4c746ad62d8aeae4cc9c328c1dd072729bb2a39d54d3ae0cf13b",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-rgb-float32-30x9-le.tif",
        "dace4ff8e45a012605ac6af7445c386144a3756429e3f6d40a4448a616fbf29c",
        Expected::Fingerprint(0xf85b_cec7_2155_007e),
    ),
    (
        "tiff-rgb-float32-96x64-be.tif",
        "5be7098d8e9bd2ac37d1f94b27dc48fe9553ad4f27efb46dbc1b2e2f22bc6049",
        Expected::Fingerprint(0xd457_5557_540a_ff02),
    ),
    (
        "tiff-rgb-float32-deflate-predictor-3-le.tif",
        "d1f7fcea768a7574df41659c2b19906c0d246d89d1e1bca827d83f1dfd0bf776",
        Expected::Fingerprint(0xd457_5557_540a_ff02),
    ),
    (
        "tiff-rgb-float32-predictor-2-le.tif",
        "8b29e1bfc8bc0c3939382eff2a9f6f003fd9e2ef574eeaf908424529a77b809b",
        Expected::Fingerprint(0xf85b_cec7_2155_007e),
    ),
    (
        "tiff-rgb-float32-predictor-3-be.tif",
        "9c124195122318dbee9976eaa22efbc7d32bcb50777817303fbb44622eb1cd33",
        Expected::Fingerprint(0xf85b_cec7_2155_007e),
    ),
    (
        "tiff-rgb-float32-tiles-predictor-3-padded.tif",
        "53c923a46e1560e97cd44e8cf31adf94c8bff8f5192f7458cc2bcca008e27c92",
        Expected::Fingerprint(0xac5a_6c59_0fa5_f505),
    ),
    (
        "tiff-rgb-float64.tif",
        "4917adfd85fe28a23692e0e1bba10c7a61639bf2046c8f535d2651c4373f9c8d",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-rgb16-30x11-le.tif",
        "c14ba1107daee051a3ef6996c63e92474e6f5c703c277429407aec96a58fbf69",
        Expected::Fingerprint(0x84f0_5a8f_5f0c_75cc),
    ),
    (
        "tiff-rgb16-96x64-be.tif",
        "80025a2ad2168cd50681b227ab45d0b9bbe6e13f06bc25b4c57768f29d52e0be",
        Expected::Fingerprint(0xd5d5_3175_4f55_4055),
    ),
    (
        "tiff-rgb32-unsigned-sample-format-1.tif",
        "f6d4b98f27e3cecf632ec1a556846d8350bbaac798baba6a9ccb9f86f43677eb",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-rgb32-unsigned-without-sample-format-be.tif",
        "19f54ac3e3430478856950b613ebbf97f0df9ab07e53182c9a2a00548969348c",
        Expected::Fingerprint(0xcc00_0000_0000_0000),
    ),
    (
        "tiff-rgb32-unsigned-without-sample-format-le.tif",
        "db2af3d797c49a5d90b9c9da516feb8bb0b3f22447878fca10fa3481a9582fb7",
        Expected::Fingerprint(0x9bcc_cc33_cc19_cc33),
    ),
    (
        "tiff-rgb4.tif",
        "5fd8be66ea74477c2abc402e770fd6ac2ef66bb458507590066efd3992ea28ce",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-rgb8-1x1.tif",
        "99e1e255b66723d254fd1c87a9b0152ecc9b6925a403037d85c493f99584acd1",
        Expected::Fingerprint(0x8000_0000_0000_0000),
    ),
    (
        "tiff-rgb8-32x32.tif",
        "13b2b7b01b75d3cf49964310f661f245e0f3fdd9e75713da39e23d7777e44f95",
        Expected::Fingerprint(0xc19d_c195_3770_b527),
    ),
    (
        "tiff-rgb8-7x5.tif",
        "e8b3b00dc1a3f4981cf16c6514c05a74c1f9bd1543142bd01bea8228369a025d",
        Expected::Fingerprint(0xab52_bf50_a2ab_40af),
    ),
    (
        "tiff-rgb8-96x64-be.tif",
        "44adf8037092fdc9e8c557590d0ab6d7daff614e9083c7e5431c7ded6e564c26",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-96x64-le.tif",
        "11e58ac153d10b7a33b3474501c59d72d2bdfbc4719106fb5732cc258710a71b",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-deflate-1000x700.tif",
        "3a1f295e4d1423b76408330aca003bd3f59068d14bb7d5d3b4561461210d26bd",
        Expected::Fingerprint(0xd500_5500_5500_5500),
    ),
    (
        "tiff-rgb8-deflate-96x64.tif",
        "37825412c3a713e3e6d1964c7a23e86763ea49dc8cfad58f667ad2d9d3e24d54",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-deflate-strips-of-16.tif",
        "fbe24e3f99d5a3abbdbc64250fe56d8cdabd3eccb49d3accfb6e892961327925",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-lzw-96x64.tif",
        "96682b00306344e05a3dfcaca9ad7d3a601ab3d40a7160c7d3545742a32ee63c",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-lzw-predictor-2.tif",
        "a45a252b4559f0fa3b487138c59360d880bd9728f292adf10b48f21ffb3a346e",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-lzw-strips-of-16-be.tif",
        "03d13040b3a1a48b909f570b9450e07f3be2e895b24adb8cf99486b4d38eaa70",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-old-deflate-96x64.tif",
        "ab3bc723530f7707bbeda977fdf2d8e7529d9391a700ad7d5ee111bd32d9a9c6",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-packbits-96x64.tif",
        "6d878a4297dbe2145a4d7d7cade350ca1b361b810c7a1eb15f3580529ffee2e9",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-packbits-strips-of-16.tif",
        "6768920d44f95add15a996454a8b4534d32fe653ef880ea534214a473692574d",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-predictor-3.tif",
        "9b1c72c3c16c03ffb030f158e77c7d59b210bbe39c75c1c56db2c6873bc34cdf",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-rgb8-rows-per-strip-absent.tif",
        "97d22d212460b34a542c341b56e3a6b37bca9b220615a00243e995da7d831aca",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-rows-per-strip-largest.tif",
        "b3719d6ef37216101ca5c3cc1e9bfdef560269fdd746e77f08e34937320fae07",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-signed.tif",
        "c2d7ae7d404b7015570485babd66fdf6bcf64da701d3e579a52fb18294e5ef1f",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-rgb8-strips-of-1.tif",
        "d4dd8f2bf6a2aa53a2370e1bf5e7d02087da940cd5ebb0fe61ab6fa56ce50062",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-strips-of-7.tif",
        "f136aebf8cd1e8d5dd2aec21ddca5c7cff099e2825fba35d133d5d69195d3f23",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgb8-tile-larger-than-picture.tif",
        "b825334174da57094d8d0e712dbfb4e6fbedaa38be7c9c485b9b271d93a53d5a",
        Expected::Fingerprint(0x9248_13bd_7237_ab96),
    ),
    (
        "tiff-rgb8-tiles-16-cropped-37x23.tif",
        "11c1f38a5271be108ed864dbf03d51f852414da4b5ddb776dd7b10b85b14177b",
        Expected::Fingerprint(0x9248_13bd_7237_ab96),
    ),
    (
        "tiff-rgb8-tiles-lzw-16-cropped-37x23.tif",
        "b5205479b3d07c815d36d6285f8d7924b7fdd8eb46116b451e5208e88157542d",
        Expected::Fingerprint(0x9248_13bd_7237_ab96),
    ),
    (
        "tiff-rgba-float32-96x64-le.tif",
        "4f0221005758107c93b3811803ccd71cddcc9963abd8f73d39fcb519782407fc",
        Expected::Fingerprint(0xd457_5557_540a_ff02),
    ),
    (
        "tiff-rgba16-96x64-le.tif",
        "075fc2a0e2a111611f526fc0bd450baa725d22c3a9e259db39a59f7cb5d891c7",
        Expected::Fingerprint(0xd5d5_3175_4f55_4055),
    ),
    (
        "tiff-rgba8-96x64-be.tif",
        "53d45782e9cb0df75d18f368065dbca1ab7a2b7ae817f71522d4e689bd901b1f",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rgba8-96x64-le.tif",
        "fc9ec1caecb6db37dc45d30ab49b9b71df8e3ce77d1d262db3b4bd283069c5ce",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-rows-per-strip-zero.tif",
        "21809b55d4003288f98be8077b47e14069d6e06419c048d66ba4a80e6ea0d330",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-sample-format-count-0.tif",
        "93a4ccf4f8fdc420f9289d706d1b12349903493d1fe51affb3ed2d372d1c9814",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-sample-format-one-value.tif",
        "a23754b49f2a6d54599f4998c428a22d9fd5a0f2654083a1e3f8a454c9de000c",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-sample-formats-mixed.tif",
        "3098e62406a7ffde9814e0e793f8e1620d57588279febc791faad334a9ab6fa2",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "tiff-samples-per-pixel-zero.tif",
        "5b00cd85f88a52ee2433f2731d6527d6293787f65ec5b9bb9d7d959c63d10d55",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-strip-and-tile-tags.tif",
        "0e02d8e6f47bc7cdefa12e440c788cb0f3910b40904bd1e3fb5b42b2d1ed28b7",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-strip-count-mismatch.tif",
        "4dacd999ca147b51752d753bc90dc29c215f078d79856d3cffb86bdbcc718a3e",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-strip-cut.tif",
        "5abe49b8a5b7af66817ecf8c6f1d4507e925f0b00271214c2868ac25fd2d68ec",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-strip-offset-past-end.tif",
        "d67455dd8040d123136215e37c6a68badb270eda3d6466f1985b57258add72fd",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-strip-offsets-missing.tif",
        "1472ac5a9bbed523c0bea17da229e0f010829728e0c8246af64259c1b2960063",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-strip-offsets-short.tif",
        "d8865b3f188f3c2e94c32ed52c526b786a60c7c7e2f8103d85a44d6cbcefb712",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-strips-reversed.tif",
        "ff95193405e1cbe789a77d6c1d02611c8bcffb736d90e30f7a7f4e235ee27f06",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-strips-sharing-one-offset.tif",
        "1bdff229cacfc71c6efd9c54ad12d2ddc695ce626c360a91868fe910ea372409",
        Expected::Fingerprint(0x8200_0000_0000_0000),
    ),
    (
        "tiff-tile-width-zero.tif",
        "d93f9f9de2945424a518612f703e6325289512165714f552cd8f17bb5b4795d8",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-two-pages-first-fingerprinted.tif",
        "2bb58a7eacdccc21e60853789d80031e2a601ecdc0c55fe38039b6512e187ff7",
        Expected::Fingerprint(0xa9ac_a9ac_a9fc_a903),
    ),
    (
        "tiff-width-ascii.tif",
        "f6bf4ae48f2d8999fda082639bd585f142ee76de6f949b0250d5ea05cdd1b8e5",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-width-missing.tif",
        "c26c8ff85f7fa4b49c21f75b5ef4ef480918d21d6e5859e702f3d1c316a600fa",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-width-signed.tif",
        "4840111bfaa67d4eec672bb943c44b6345da0cebe5dd7ce3537ad28057b10cab",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-width-zero.tif",
        "849e5b19e161de1d5a8c7a8aa4c421768bfad104dfe4464a40f53543fd7b9bd8",
        Expected::NoFingerprint("damage"),
    ),
    (
        "tiff-ycbcr.tif",
        "77806b313a2d97bf99b7a2e3f60a269d1c29c88eb11fce43694c4aec4c6c6f6e",
        Expected::NoFingerprint("unsupported"),
    ),
];

pub fn tiff_expected_fingerprints() -> Vec<String> {
    TIFF_REFERENCE
        .iter()
        .filter(|(name, _, _)| *name != DEFLATE_TABLE_THE_INFLATER_REFUSES)
        .filter_map(|(_, _, expected)| match expected {
            Expected::Fingerprint(hash) => Some(format!("{hash:016x}")),
            Expected::NoFingerprint(_) => None,
        })
        .collect()
}

pub fn tiff_declaring_a_large_picture() -> Vec<u8> {
    group_4_of_white_lines(8_000, 8_000)
}

pub fn group_4_of_white_lines(width: u32, height: u32) -> Vec<u8> {
    let mut writer = MostSignificantFirst::new();
    for _ in 0..height {
        writer.put_bits(GROUP_4_VERTICAL[3]);
    }
    writer.put_bits(GROUP_4_END);
    picture(width, height, WHITE_IS_ZERO, 1, 1)
        .compressed(GROUP_4)
        .with_chunk_data(vec![writer.finish()])
        .encoded()
}

pub fn tiff_of_one_row_strips(count: u32, compression: u16) -> Vec<u8> {
    grey8(1, count)
        .rows_per_strip(1)
        .compressed(compression)
        .encoded()
}

pub fn tiff_of_strips_sharing_one_deflate_stream(count: u32) -> Vec<u8> {
    strips_sharing_one_chunk(1, count, DEFLATE, &deflated(&vec![0; 4 << 20])).encoded()
}

pub fn tiff_of_jpeg_strips_sharing_one_jpeg(count: u32, jpeg_side: u16) -> Vec<u8> {
    strips_sharing_one_chunk(16, count, JPEG, &headers_only_jpeg(jpeg_side, jpeg_side)).encoded()
}

pub fn tiff_of_one_row_jpeg_strips(count: u32) -> Vec<u8> {
    strips_sharing_one_chunk(16, count, JPEG, &jpegs::grey(16, 1).encoded()).encoded()
}

pub fn tiff_of_one_jpeg_strip(side: u16) -> Vec<u8> {
    jpeg_picture(BLACK_IS_ZERO, 1, &jpegs::grey(side, side)).encoded()
}

pub fn tiff_of_a_progressive_jpeg_strip_making_up_symbols(scans: usize) -> Vec<u8> {
    let jpeg =
        jpegs::jpeg_of_scans_of_symbols(scans, jpegs::ScanSymbols::OfTheLongestCodeInFirstScans);
    let side = u32::from(jpegs::SIDE_OF_MADE_UP_SYMBOLS);
    grey8(side, side)
        .compressed(JPEG)
        .with_chunk_data(vec![jpeg])
        .encoded()
}

pub fn tiff_of_a_jpeg_strip_with_segments(segments: &[u8]) -> Vec<u8> {
    let chunk = jpegs::with_segments(
        &jpegs::grey(16, 16).encoded(),
        segments,
        &jpegs::SegmentsPlace::BeforeTheFrame,
    );
    strips_sharing_one_chunk(16, 1, JPEG, &chunk).encoded()
}

pub fn tiff_of_a_jpeg_strip_declaring_a_second_frame(
    first_width: u16,
    second_side: u16,
) -> Vec<u8> {
    let mut chunk = headers_only_jpeg(first_width, 16);
    let [high, low] = second_side.to_be_bytes();
    chunk.extend_from_slice(&[
        0xff, 0xc0, 0x00, 0x0b, 0x08, high, low, high, low, 0x01, 0x01, 0x11, 0x00,
    ]);
    strips_sharing_one_chunk(16, 1, JPEG, &chunk).encoded()
}

pub fn tiff_after_lzw_clear_codes(count: usize) -> Vec<u8> {
    let tiff = rgb8(96, 64).compressed(LZW);
    let strip = lzw(&tiff.raw_chunks()[0]);
    tiff.with_chunk_data(vec![[lzw_clear_codes(count), strip].concat()])
        .encoded()
}

pub fn tiff_after_packbits_no_ops(count: usize) -> Vec<u8> {
    let tiff = rgb8(96, 64).compressed(PACKBITS);
    let strip = packbits(&tiff.raw_chunks()[0]);
    tiff.with_chunk_data(vec![[vec![0x80; count], strip].concat()])
        .encoded()
}

pub fn tiff_of_a_long_value_list(count: usize) -> Vec<u8> {
    rgb8(96, 64)
        .with(bytes_entry(BITS_PER_SAMPLE, SHORT, &vec![8; count * 2]))
        .encoded()
}

pub fn tiff_of_many_directory_entries(count: u16) -> Vec<u8> {
    let mut tiff = rgb8(96, 64);
    for tag in 0..count {
        tiff = tiff.appended(entry(1_000_u16.wrapping_add(tag), BYTE, &[1]));
    }
    tiff.encoded()
}

pub fn tiff_of_deflate_strips_ahead_of_their_rows(count: u32) -> Vec<u8> {
    let stream = deflated(&vec![0x5a; 64 << 10]);
    strips_sharing_one_chunk(1, count, DEFLATE, &stream).encoded()
}

pub fn tall_tiff(one_strip: bool) -> Vec<u8> {
    let tiff = grey8(256, 20_000).compressed(DEFLATE);
    if one_strip {
        tiff.encoded()
    } else {
        tiff.rows_per_strip(16).encoded()
    }
}
