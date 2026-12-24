#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

const SOI: u8 = 0xd8;
const EOI: u8 = 0xd9;
const SOF_BASELINE: u8 = 0xc0;
const SOF_PROGRESSIVE: u8 = 0xc2;
const DHT: u8 = 0xc4;
const DQT: u8 = 0xdb;
const DRI: u8 = 0xdd;
const SOS: u8 = 0xda;
const APP14: u8 = 0xee;
const DC_CATEGORIES: u8 = 12;
const AC_CODE_LENGTH: u32 = 8;
const DC_CODE_LENGTH: u32 = 4;

#[derive(Clone, Copy)]
pub struct Component {
    pub horizontal: u8,
    pub vertical: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    Baseline,
    BaselineScanPerComponent,
    Progressive { repeated_last_scans: usize },
}

#[derive(Clone)]
pub struct Jpeg {
    pub width: u16,
    pub height: u16,
    pub components: Vec<Component>,
    pub coding: Coding,
    pub restart_interval: u16,
    pub adobe_transform: Option<u8>,
    pub pattern: u32,
}

pub fn grey(width: u16, height: u16) -> Jpeg {
    Jpeg {
        width,
        height,
        components: vec![Component {
            horizontal: 1,
            vertical: 1,
        }],
        coding: Coding::Baseline,
        restart_interval: 0,
        adobe_transform: None,
        pattern: 0,
    }
}

pub fn colour(width: u16, height: u16, luma_sampling: (u8, u8)) -> Jpeg {
    let chroma = Component {
        horizontal: 1,
        vertical: 1,
    };
    Jpeg {
        components: vec![
            Component {
                horizontal: luma_sampling.0,
                vertical: luma_sampling.1,
            },
            chroma,
            chroma,
        ],
        ..grey(width, height)
    }
}

pub fn luma_upsampled(width: u16, height: u16, chroma_sampling: (u8, u8)) -> Jpeg {
    let chroma = Component {
        horizontal: chroma_sampling.0,
        vertical: chroma_sampling.1,
    };
    Jpeg {
        components: vec![
            Component {
                horizontal: 1,
                vertical: 1,
            },
            chroma,
            chroma,
        ],
        ..grey(width, height)
    }
}

pub fn four_components(width: u16, height: u16, adobe_transform: Option<u8>) -> Jpeg {
    let one = Component {
        horizontal: 1,
        vertical: 1,
    };
    Jpeg {
        components: vec![one; 4],
        adobe_transform,
        ..grey(width, height)
    }
}

impl Jpeg {
    pub fn progressive(self, repeated_last_scans: usize) -> Self {
        Self {
            coding: Coding::Progressive {
                repeated_last_scans,
            },
            ..self
        }
    }

    pub fn scan_per_component(self) -> Self {
        Self {
            coding: Coding::BaselineScanPerComponent,
            ..self
        }
    }

    pub fn restarting_every(self, restart_interval: u16) -> Self {
        Self {
            restart_interval,
            ..self
        }
    }

    pub fn with_pattern(self, pattern: u32) -> Self {
        Self { pattern, ..self }
    }

    pub fn encoded(&self) -> Vec<u8> {
        let mut out = vec![0xff, SOI];
        if let Some(transform) = self.adobe_transform {
            let mut adobe = b"Adobe".to_vec();
            adobe.extend_from_slice(&[0, 100, 0, 0, 0, 0, transform]);
            segment(&mut out, APP14, &adobe);
        }
        segment(&mut out, DQT, &quantisation_table());
        let progressive = matches!(self.coding, Coding::Progressive { .. });
        segment(
            &mut out,
            if progressive {
                SOF_PROGRESSIVE
            } else {
                SOF_BASELINE
            },
            &self.frame_header(),
        );
        segment(&mut out, DHT, &huffman_tables());
        if self.restart_interval > 0 {
            segment(&mut out, DRI, &self.restart_interval.to_be_bytes());
        }
        for scan in self.scans() {
            segment(&mut out, SOS, &scan.header());
            out.extend(self.entropy_coded(&scan));
        }
        out.extend_from_slice(&[0xff, EOI]);
        out
    }

    pub fn headers_only(&self) -> Vec<u8> {
        let encoded = Self {
            width: 8,
            height: 8,
            ..self.clone()
        }
        .encoded();
        let scan = encoded
            .windows(2)
            .position(|pair| pair == [0xff, SOS])
            .unwrap();
        let mut headers = encoded[..scan].to_vec();
        let frame = headers
            .windows(2)
            .position(|pair| pair == [0xff, SOF_BASELINE] || pair == [0xff, SOF_PROGRESSIVE])
            .unwrap();
        headers[frame + 5..frame + 7].copy_from_slice(&self.height.to_be_bytes());
        headers[frame + 7..frame + 9].copy_from_slice(&self.width.to_be_bytes());
        let first_scan = &self.scans()[0];
        segment(&mut headers, SOS, &first_scan.header());
        headers.extend_from_slice(&[0; 20]);
        headers
    }

    fn frame_header(&self) -> Vec<u8> {
        let mut header = vec![8];
        header.extend_from_slice(&self.height.to_be_bytes());
        header.extend_from_slice(&self.width.to_be_bytes());
        header.push(self.components.len() as u8);
        for (index, component) in self.components.iter().enumerate() {
            header.extend_from_slice(&[
                index as u8 + 1,
                (component.horizontal << 4) | component.vertical,
                0,
            ]);
        }
        header
    }

    fn largest_sampling(&self) -> (u32, u32) {
        let horizontal = self.components.iter().map(|c| c.horizontal).max().unwrap();
        let vertical = self.components.iter().map(|c| c.vertical).max().unwrap();
        (u32::from(horizontal), u32::from(vertical))
    }

    fn interleaved_units(&self) -> (u32, u32) {
        let (horizontal, vertical) = self.largest_sampling();
        (
            u32::from(self.width).div_ceil(8 * horizontal),
            u32::from(self.height).div_ceil(8 * vertical),
        )
    }

    fn component_blocks(&self, component: usize) -> (u32, u32) {
        let (horizontal, vertical) = self.largest_sampling();
        let sampling = self.components[component];
        let columns = (u32::from(self.width) * u32::from(sampling.horizontal)).div_ceil(horizontal);
        let rows = (u32::from(self.height) * u32::from(sampling.vertical)).div_ceil(vertical);
        (columns.div_ceil(8), rows.div_ceil(8))
    }

    fn scans(&self) -> Vec<Scan> {
        let all: Vec<usize> = (0..self.components.len()).collect();
        match self.coding {
            Coding::Baseline => vec![Scan {
                components: all,
                first: 0,
                last: 63,
            }],
            Coding::BaselineScanPerComponent => all
                .iter()
                .map(|component| Scan {
                    components: vec![*component],
                    first: 0,
                    last: 63,
                })
                .collect(),
            Coding::Progressive {
                repeated_last_scans,
            } => {
                let mut scans = vec![Scan {
                    components: all.clone(),
                    first: 0,
                    last: 0,
                }];
                for component in &all {
                    for (first, last) in [(1, 5), (6, 63)] {
                        scans.push(Scan {
                            components: vec![*component],
                            first,
                            last,
                        });
                    }
                }
                let last = scans.last().unwrap().clone();
                scans.extend(std::iter::repeat_n(last, repeated_last_scans));
                scans
            }
        }
    }

    fn coefficient(&self, component: usize, column: u32, row: u32, index: u32) -> i32 {
        let seed = column * 11 + row * 7 + component as u32 * 29 + self.pattern * 13;
        match index {
            0 => (seed % 61) as i32 - 30,
            1..=5 => {
                ((column * 3 + row * 5 + index * 7 + component as u32 + self.pattern) % 7) as i32
                    - 3
            }
            _ => 0,
        }
    }

    fn entropy_coded(&self, scan: &Scan) -> Vec<u8> {
        let mut bits = BitWriter::default();
        let mut predictions = vec![0_i32; self.components.len()];
        let units = self.scan_units(scan);
        for (unit_index, blocks) in units.iter().enumerate() {
            if self.restart_interval > 0
                && unit_index > 0
                && unit_index % usize::from(self.restart_interval) == 0
            {
                bits.restart(((unit_index / usize::from(self.restart_interval) - 1) % 8) as u8);
                predictions.fill(0);
            }
            for (component, column, row) in blocks {
                self.write_block(&mut bits, scan, &mut predictions, *component, *column, *row);
            }
        }
        bits.finish()
    }

    fn scan_units(&self, scan: &Scan) -> Vec<Vec<(usize, u32, u32)>> {
        if scan.components.len() == 1 {
            let component = scan.components[0];
            let (columns, rows) = self.component_blocks(component);
            return (0..rows)
                .flat_map(|row| (0..columns).map(move |column| vec![(component, column, row)]))
                .collect();
        }
        let (across, down) = self.interleaved_units();
        let mut units = Vec::new();
        for unit_row in 0..down {
            for unit_column in 0..across {
                let mut blocks = Vec::new();
                for component in &scan.components {
                    let sampling = self.components[*component];
                    for v in 0..u32::from(sampling.vertical) {
                        for h in 0..u32::from(sampling.horizontal) {
                            blocks.push((
                                *component,
                                unit_column * u32::from(sampling.horizontal) + h,
                                unit_row * u32::from(sampling.vertical) + v,
                            ));
                        }
                    }
                }
                units.push(blocks);
            }
        }
        units
    }

    fn write_block(
        &self,
        bits: &mut BitWriter,
        scan: &Scan,
        predictions: &mut [i32],
        component: usize,
        column: u32,
        row: u32,
    ) {
        if scan.first == 0 {
            let value = self.coefficient(component, column, row, 0);
            let difference = value - predictions[component];
            predictions[component] = value;
            let (category, extra) = magnitude(difference);
            bits.put(u32::from(category), DC_CODE_LENGTH);
            bits.put(extra, u32::from(category));
        }
        let first = scan.first.max(1);
        if scan.last < first {
            return;
        }
        let mut run = 0_u32;
        for index in first..=scan.last {
            let value = self.coefficient(component, column, row, index);
            if value == 0 {
                run += 1;
                continue;
            }
            while run > 15 {
                bits.put(ac_code(0xf0), AC_CODE_LENGTH);
                run -= 16;
            }
            let (category, extra) = magnitude(value);
            bits.put(ac_code(((run as u8) << 4) | category), AC_CODE_LENGTH);
            bits.put(extra, u32::from(category));
            run = 0;
        }
        if run > 0 {
            bits.put(ac_code(0x00), AC_CODE_LENGTH);
        }
    }
}

#[derive(Clone)]
struct Scan {
    components: Vec<usize>,
    first: u32,
    last: u32,
}

impl Scan {
    fn header(&self) -> Vec<u8> {
        let mut header = vec![self.components.len() as u8];
        for component in &self.components {
            header.extend_from_slice(&[*component as u8 + 1, 0x00]);
        }
        header.extend_from_slice(&[self.first as u8, self.last as u8, 0]);
        header
    }
}

fn segment(out: &mut Vec<u8>, marker: u8, data: &[u8]) {
    out.extend_from_slice(&[0xff, marker]);
    out.extend_from_slice(&((data.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn quantisation_table() -> Vec<u8> {
    let mut table = vec![0];
    table.extend((0..64_u32).map(|index| if index == 0 { 8 } else { 4 + index / 4 } as u8));
    table
}

fn ac_symbols() -> Vec<u8> {
    let mut symbols = vec![0x00, 0xf0];
    for run in 0..16_u8 {
        for size in 1..=10_u8 {
            symbols.push((run << 4) | size);
        }
    }
    symbols
}

fn ac_code(symbol: u8) -> u32 {
    ac_symbols().iter().position(|s| *s == symbol).unwrap() as u32
}

fn huffman_tables() -> Vec<u8> {
    let mut tables = vec![0x00];
    let mut dc_counts = [0_u8; 16];
    dc_counts[DC_CODE_LENGTH as usize - 1] = DC_CATEGORIES;
    tables.extend_from_slice(&dc_counts);
    tables.extend(0..DC_CATEGORIES);
    tables.push(0x10);
    let symbols = ac_symbols();
    let mut ac_counts = [0_u8; 16];
    ac_counts[AC_CODE_LENGTH as usize - 1] = symbols.len() as u8;
    tables.extend_from_slice(&ac_counts);
    tables.extend(symbols);
    tables
}

fn magnitude(value: i32) -> (u8, u32) {
    let category = (32 - value.unsigned_abs().leading_zeros()) as u8;
    let extra = if value < 0 { value - 1 } else { value };
    let mask = (1_u32 << category) - 1;
    (category, (extra as u32) & mask)
}

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    pending: u32,
    count: u32,
}

impl BitWriter {
    fn put(&mut self, value: u32, length: u32) {
        for bit in (0..length).rev() {
            self.pending = (self.pending << 1) | ((value >> bit) & 1);
            self.count += 1;
            if self.count == 8 {
                self.flush_byte();
            }
        }
    }

    fn flush_byte(&mut self) {
        let byte = self.pending as u8;
        self.out.push(byte);
        if byte == 0xff {
            self.out.push(0);
        }
        self.pending = 0;
        self.count = 0;
    }

    fn pad(&mut self) {
        while self.count != 0 {
            self.put(1, 1);
        }
    }

    fn restart(&mut self, number: u8) {
        self.pad();
        self.out.extend_from_slice(&[0xff, 0xd0 + number]);
    }

    fn finish(mut self) -> Vec<u8> {
        self.pad();
        self.out
    }
}

const SOF_PRECISION_OFFSET: usize = 4;

pub fn frame_marked(jpeg: &[u8], frame_marker: u8) -> Vec<u8> {
    let mut marked = jpeg.to_vec();
    let frame = frame_position(&marked);
    marked[frame + 1] = frame_marker;
    marked
}

pub fn frame_precision(jpeg: &[u8], precision: u8) -> Vec<u8> {
    let mut marked = jpeg.to_vec();
    let frame = frame_position(&marked);
    marked[frame + SOF_PRECISION_OFFSET] = precision;
    marked
}

fn frame_position(jpeg: &[u8]) -> usize {
    jpeg.windows(2)
        .position(|pair| pair == [0xff, SOF_BASELINE] || pair == [0xff, SOF_PROGRESSIVE])
        .unwrap()
}

pub fn with_corrupt_scan(jpeg: &[u8]) -> Vec<u8> {
    let mut corrupt = jpeg.to_vec();
    let middle = corrupt.len() / 2;
    for byte in &mut corrupt[middle..middle + 16] {
        *byte = if *byte == 0xff { 0x00 } else { *byte ^ 0x5a };
    }
    corrupt
}

pub fn jpeg_fixtures() -> std::collections::BTreeMap<&'static str, Vec<u8>> {
    let big = colour(1000, 700, (2, 2)).encoded();
    let big_progressive = colour(1000, 700, (1, 1)).progressive(0).encoded();
    let plain = colour(96, 64, (2, 2)).encoded();
    let grey_progressive_scans = |total: usize| grey(64, 64).progressive(total - 3).encoded();
    [
        ("jpeg-grey-96x64.jpg", grey(96, 64).encoded()),
        ("jpeg-444-96x64.jpg", colour(96, 64, (1, 1)).encoded()),
        ("jpeg-422-96x64.jpg", colour(96, 64, (2, 1)).encoded()),
        ("jpeg-420-96x64.jpg", plain.clone()),
        ("jpeg-440-96x64.jpg", colour(96, 64, (1, 2)).encoded()),
        ("jpeg-411-96x64.jpg", colour(96, 64, (4, 1)).encoded()),
        (
            "jpeg-luma-upsampled-h2v2-96x64.jpg",
            luma_upsampled(96, 64, (2, 2)).encoded(),
        ),
        (
            "jpeg-luma-upsampled-h2v1-96x64.jpg",
            luma_upsampled(96, 64, (2, 1)).encoded(),
        ),
        (
            "jpeg-luma-upsampled-h1v2-96x64.jpg",
            luma_upsampled(96, 64, (1, 2)).encoded(),
        ),
        (
            "jpeg-luma-upsampled-h2v2-odd-37x23.jpg",
            luma_upsampled(37, 23, (2, 2)).encoded(),
        ),
        (
            "jpeg-progressive-luma-upsampled-h2v2-96x64.jpg",
            luma_upsampled(96, 64, (2, 2)).progressive(0).encoded(),
        ),
        ("jpeg-420-odd-37x23.jpg", colour(37, 23, (2, 2)).encoded()),
        ("jpeg-420-7x5.jpg", colour(7, 5, (2, 2)).encoded()),
        ("jpeg-420-32x32.jpg", colour(32, 32, (2, 2)).encoded()),
        ("jpeg-444-1x1.jpg", colour(1, 1, (1, 1)).encoded()),
        ("jpeg-grey-1x200.jpg", grey(1, 200).encoded()),
        ("jpeg-420-1000x700.jpg", big.clone()),
        (
            "jpeg-progressive-420-96x64.jpg",
            colour(96, 64, (2, 2)).progressive(0).encoded(),
        ),
        (
            "jpeg-progressive-grey-96x64.jpg",
            grey(96, 64).progressive(0).encoded(),
        ),
        ("jpeg-progressive-444-1000x700.jpg", big_progressive.clone()),
        (
            "jpeg-restart-420-96x64.jpg",
            colour(96, 64, (2, 2)).restarting_every(3).encoded(),
        ),
        (
            "jpeg-scan-per-component-444-96x64.jpg",
            colour(96, 64, (1, 1)).scan_per_component().encoded(),
        ),
        (
            "jpeg-scan-per-component-420-96x64.jpg",
            colour(96, 64, (2, 2)).scan_per_component().encoded(),
        ),
        (
            "jpeg-cmyk-96x64.jpg",
            four_components(96, 64, Some(0)).encoded(),
        ),
        (
            "jpeg-ycck-96x64.jpg",
            four_components(96, 64, Some(2)).encoded(),
        ),
        (
            "jpeg-four-components-no-adobe-96x64.jpg",
            four_components(96, 64, None).encoded(),
        ),
        (
            "jpeg-rgb-adobe-96x64.jpg",
            Jpeg {
                adobe_transform: Some(0),
                ..colour(96, 64, (1, 1))
            }
            .encoded(),
        ),
        (
            "jpeg-other-pattern-420-96x64.jpg",
            colour(96, 64, (2, 2)).with_pattern(5).encoded(),
        ),
        (
            "jpeg-truncated-half-1000x700.jpg",
            big[..big.len() / 2].to_vec(),
        ),
        ("jpeg-no-eoi-1000x700.jpg", big[..big.len() - 2].to_vec()),
        (
            "jpeg-headers-only-1000x700.jpg",
            colour(1000, 700, (2, 2)).headers_only(),
        ),
        (
            "jpeg-progressive-truncated-1000x700.jpg",
            big_progressive[..big_progressive.len() / 2].to_vec(),
        ),
        ("jpeg-corrupt-scan-1000x700.jpg", with_corrupt_scan(&big)),
        (
            "jpeg-appended-96x64.jpg",
            [&plain[..], &b"trailing bytes after the picture".repeat(8)].concat(),
        ),
        (
            "jpeg-progressive-100-scans-64x64.jpg",
            grey_progressive_scans(100),
        ),
        (
            "jpeg-progressive-101-scans-64x64.jpg",
            grey_progressive_scans(101),
        ),
        ("jpeg-12bit-96x64.jpg", frame_precision(&plain, 12)),
        ("jpeg-arithmetic-96x64.jpg", frame_marked(&plain, 0xc9)),
        ("jpeg-lossless-96x64.jpg", frame_marked(&plain, 0xc3)),
        ("jpeg-no-frame.jpg", jpeg_without_frame()),
    ]
    .into_iter()
    .collect()
}

fn jpeg_without_frame() -> Vec<u8> {
    [
        &[0xff, SOI, 0xff, 0xe0, 0x00, 0x10][..],
        b"JFIF\0",
        &[1, 1, 0, 0, 1, 0, 1, 0, 0, 0xff, EOI],
    ]
    .concat()
}

pub fn jpeg_cost_cases() -> std::collections::BTreeMap<&'static str, Vec<u8>> {
    [
        (
            "jpeg-grey-headers-only-23000x23000.jpg",
            grey(23_000, 23_000).headers_only(),
        ),
        (
            "jpeg-420-headers-only-13000x13000.jpg",
            colour(13_000, 13_000, (2, 2)).headers_only(),
        ),
        (
            "jpeg-444-headers-only-65535x65535.jpg",
            colour(65_535, 65_535, (1, 1)).headers_only(),
        ),
    ]
    .into_iter()
    .collect()
}

#[derive(Clone, Copy, Debug)]
pub enum Expected {
    Fingerprint(u64),
    NoFingerprint(&'static str),
}

pub const STUDY_JPEG: &str = "jpeg-420-96x64.jpg";
pub const STUDY_JPEG_FINGERPRINT: &str = "b007ad28ac9fec1e";

pub const JPEG_REFERENCE: [(&str, &str, Expected); 40] = [
    (
        "jpeg-12bit-96x64.jpg",
        "e8b8f7dd510ef7f2862bea8108c82d6fbe2bc1d20b4d43486c38ea60426f9d46",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "jpeg-411-96x64.jpg",
        "695b2ca748aa5becdca5fa33bb842c27e790bb010efdb3a2fec43966fc16cf50",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-420-1000x700.jpg",
        "57ef0eac47ef0937af92627f2106917878975289163dddcfdc58f6d3126bfb59",
        Expected::Fingerprint(0xabd1_b7a2_8531_c5d4),
    ),
    (
        "jpeg-420-32x32.jpg",
        "8f8d4b7aa6f4c81aac42c640d830712430c4827f4ee3543a755ea2169d752486",
        Expected::Fingerprint(0xa54d_d841_858f_1bdb),
    ),
    (
        "jpeg-420-7x5.jpg",
        "8213a453649c08221b948364dcfd505303466d37dfb546ddc7b11f1b19781fc0",
        Expected::Fingerprint(0x9723_6e32_34f9_82dc),
    ),
    (
        "jpeg-420-96x64.jpg",
        "c00ed4c755961dced4c6f9ce030dbbf2e67027a4be8218d1511c3aae416df8e1",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-420-odd-37x23.jpg",
        "ba98b428ee19f037524052e2b56d15c89408a9bd63968e1e611e879c3ca92dad",
        Expected::Fingerprint(0xaa6c_a883_8dd9_5b1b),
    ),
    (
        "jpeg-422-96x64.jpg",
        "a684c4ad1b16000885398dd888227136b17a1fd6a7aab7ae65f27c3adf633639",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-440-96x64.jpg",
        "0d27edcacb2d3d7b3c50b383b477986996af159f36493bda09c67f3d267f20ef",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-444-1x1.jpg",
        "7f9034863663999bd4162fe423015cabc4ced68bf29feda8ebe832125e6a6927",
        Expected::Fingerprint(0x8000_0000_0000_0000),
    ),
    (
        "jpeg-444-96x64.jpg",
        "dc875b68dd0d0579afb66cd430bc8ec03ce50e5216cfee1f73a597b27faf7c4a",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-appended-96x64.jpg",
        "b49c129cf325f87c918c85f59c86e6826efdba2348c05fae70b6a13574d8e374",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-arithmetic-96x64.jpg",
        "885746df377c1e9f93b2f4cca81b410c265559ef2942aad5f4696f4e9afa0f32",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "jpeg-cmyk-96x64.jpg",
        "8afbe6b801fed93d5beb66e5d6a29457700319fc93c97094d4788631d071f81a",
        Expected::Fingerprint(0xa8fa_5206_fe05_0abf),
    ),
    (
        "jpeg-corrupt-scan-1000x700.jpg",
        "34f039c7d4525fa68c815681a931625831bb4e298d61a071ad725927b6e4b4d1",
        Expected::Fingerprint(0xf1f3_d7a2_a2b1_5580),
    ),
    (
        "jpeg-four-components-no-adobe-96x64.jpg",
        "99b8effa41c87650a0073f88a1c46501e0cda59df6976174192d6c80d5b85fdb",
        Expected::Fingerprint(0xa8fa_5206_fe05_0abf),
    ),
    (
        "jpeg-grey-1x200.jpg",
        "5f027f85177847dee43d03f8ddb4506abae91485a6ca24dd7cd681a017113a79",
        Expected::Fingerprint(0x8000_0000_0000_8080),
    ),
    (
        "jpeg-grey-96x64.jpg",
        "2aeb0b4624a6dde912137d45ee425e66d809e62bfdf6c7de44d57ef0c3a9973d",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-headers-only-1000x700.jpg",
        "73652fabbc16682117133d58a8d71c860ac3e074bf0472d5029e4eb59ca90cb1",
        Expected::Fingerprint(0x8000_0000_0000_0000),
    ),
    (
        "jpeg-lossless-96x64.jpg",
        "7a4d32b1c9afa09a626fd4247ecbbcc2be7fec18fb025cc91816aa145288b720",
        Expected::NoFingerprint("unsupported"),
    ),
    (
        "jpeg-luma-upsampled-h1v2-96x64.jpg",
        "d1e575c8d36c43553a389595467647f640c63f274fd4ec7fac78085af0cccd73",
        Expected::Fingerprint(0x862c_a8ce_f431_57d3),
    ),
    (
        "jpeg-luma-upsampled-h2v1-96x64.jpg",
        "d84fe078701758f97ec3a71c4a3610961519c9d3e35ff9ebb3aebf9b642d023e",
        Expected::Fingerprint(0xc71c_b1ae_2bb9_8ca4),
    ),
    (
        "jpeg-luma-upsampled-h2v2-96x64.jpg",
        "6860d8927b3248daf9e0304f8e7010ffcc5e66d4d2ce4fb819bac5c185141620",
        Expected::NoFingerprint("damage"),
    ),
    (
        "jpeg-luma-upsampled-h2v2-odd-37x23.jpg",
        "c356ba4cbe0387baf10904c7b629f78f94fe4b9c850b018ffc123206bea8c79d",
        Expected::NoFingerprint("damage"),
    ),
    (
        "jpeg-no-eoi-1000x700.jpg",
        "68ddd561842e386b1a9fb746ce040f00cfce4e895559583c60ecae39369effdd",
        Expected::Fingerprint(0xabd1_b7a2_8531_c5d4),
    ),
    (
        "jpeg-no-frame.jpg",
        "d20f6ffd523b78a86cd2f916fa34af5d1918d75f7b142237c752ad6b254213ab",
        Expected::NoFingerprint("damage"),
    ),
    (
        "jpeg-other-pattern-420-96x64.jpg",
        "8fe5c0eeddf9a8561af80a45c20ef96b50a94ce96a58803e7ecf9b5e902a455d",
        Expected::Fingerprint(0x9907_8d5c_ca6c_1bf4),
    ),
    (
        "jpeg-progressive-100-scans-64x64.jpg",
        "1df48eef1a5b286934e4ad7fe46351fa7e7118ea33c6235434d3fb9f47b8e7af",
        Expected::Fingerprint(0xa10b_1823_56be_d73b),
    ),
    (
        "jpeg-progressive-101-scans-64x64.jpg",
        "ef1b63165308c76cc149e4c3782cdb00c4f57d6f75a83a9de51c1bbcb0d254fe",
        Expected::NoFingerprint("damage"),
    ),
    (
        "jpeg-progressive-420-96x64.jpg",
        "63248f3bb7e7c4ac4c0b43bc61295eb161e42957949a5141e0ee5967b2ab589d",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-progressive-444-1000x700.jpg",
        "94317cf484593712dacbbe88656b3574b5078ff6adc0f510963b7e54987a6a36",
        Expected::Fingerprint(0xabd1_b7a2_8531_c5d4),
    ),
    (
        "jpeg-progressive-grey-96x64.jpg",
        "e9b24628d26c130a32c72842c141cd29b1577b121f6f36b028147e5e87d78ed7",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-progressive-luma-upsampled-h2v2-96x64.jpg",
        "b3eac354a24d62f4c1077f3ef9862a8cd79f1d292725acfcca058bd261fd2e41",
        Expected::NoFingerprint("damage"),
    ),
    (
        "jpeg-progressive-truncated-1000x700.jpg",
        "cf1e56c023e002088125a682a926e1b3787a68a25d95e9f75ed86457c31d8735",
        Expected::Fingerprint(0xabd1_b7a2_8531_c5d4),
    ),
    (
        "jpeg-restart-420-96x64.jpg",
        "c36855cc1e6ae60b3b2f4187bcf5115ad48b1b00a70c9c4b5602f6587a3f8932",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-rgb-adobe-96x64.jpg",
        "62bb01adef0a4798c09f58bbc703b9cd2308b15b8c767b74ceac6f290a8d8938",
        Expected::Fingerprint(0xb89a_7004_3e9f_58be),
    ),
    (
        "jpeg-scan-per-component-420-96x64.jpg",
        "6c2e67ca2c7ca67c40dbc2bf121bc1e3f782b27ab6a351e87f415fd7dcd77a92",
        Expected::Fingerprint(0x8b0c_a657_62f3_a2ea),
    ),
    (
        "jpeg-scan-per-component-444-96x64.jpg",
        "68ab5cf90a0e497bea1beaed6f9ab2d49b50327e8643f4a937737e19b9ea42a1",
        Expected::Fingerprint(0xb007_ad28_ac9f_ec1e),
    ),
    (
        "jpeg-truncated-half-1000x700.jpg",
        "24fce07245076204ae7a56dc1c395efd58150e903f52796bb56bf6c46f39f5d4",
        Expected::Fingerprint(0xd5f3_aaa2_55b5_aa80),
    ),
    (
        "jpeg-ycck-96x64.jpg",
        "32c68700a5a68e90b6e9dbcd0c471245129fa26266b858b0b1ce85eaa1c4cec0",
        Expected::Fingerprint(0x8ff8_5287_4765_1b31),
    ),
];

pub fn jpeg_expected_fingerprints() -> Vec<String> {
    JPEG_REFERENCE
        .iter()
        .filter_map(|(_, _, expected)| match expected {
            Expected::Fingerprint(hash) => Some(format!("{hash:016x}")),
            Expected::NoFingerprint(_) => None,
        })
        .collect()
}

pub fn jpeg_declaring_a_large_picture() -> Vec<u8> {
    grey(2_000, 2_000).headers_only()
}

pub fn jpeg_of_progressive_scans(total: usize) -> Vec<u8> {
    grey(256, 256).progressive(total - 3).encoded()
}

pub fn jpeg_of_empty_scans(count: usize) -> Vec<u8> {
    let picture = colour(256, 256, (1, 1)).scan_per_component();
    let encoded = picture.encoded();
    let first_scan = encoded
        .windows(2)
        .position(|pair| pair == [0xff, SOS])
        .unwrap();
    let mut out = encoded[..first_scan].to_vec();
    let empty = Scan {
        components: vec![0],
        first: 0,
        last: 63,
    };
    for _ in 0..count {
        segment(&mut out, SOS, &empty.header());
    }
    out.extend_from_slice(&[0xff, EOI]);
    out
}

pub fn jpeg_restarting_after_every_block() -> Vec<u8> {
    grey(256, 256).restarting_every(1).encoded()
}

pub fn jpeg_of_restarted_scans(scans: usize, restarts_in_a_scan: usize) -> Vec<u8> {
    let (width, height) = (64_u16, 2_048_u16);
    let units = u32::from(width).div_ceil(8) * u32::from(height).div_ceil(8);
    let restart_interval = (units - u32::from(width).div_ceil(8)) as u16;
    let mut out = vec![0xff, SOI];
    let mut flat_table = vec![0];
    flat_table.extend([1_u8; 64]);
    segment(&mut out, DQT, &flat_table);
    let mut frame = vec![8];
    frame.extend_from_slice(&height.to_be_bytes());
    frame.extend_from_slice(&width.to_be_bytes());
    frame.extend_from_slice(&[3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0]);
    segment(&mut out, SOF_BASELINE, &frame);
    for class in [0x00_u8, 0x10] {
        let mut table = vec![class, 1];
        table.extend([0_u8; 15]);
        table.push(0);
        segment(&mut out, DHT, &table);
    }
    segment(&mut out, DRI, &restart_interval.to_be_bytes());
    for _ in 0..scans {
        segment(&mut out, SOS, &[1, 1, 0x00, 0, 63, 0]);
        out.push(0);
        for restart in 0..restarts_in_a_scan {
            out.extend_from_slice(&[0xff, 0xd0 + (restart % 8) as u8, 0]);
        }
    }
    out.extend_from_slice(&[0xff, EOI]);
    out
}

pub const SIDE_OF_MADE_UP_SYMBOLS: u16 = 512;

#[derive(Clone, Copy)]
pub enum ScanSymbols {
    InFirstScans,
    InRefiningScans,
    InScansOfTheWholePictureDecoder,
    AroundRestarts,
    OfTheLongestCodeInFirstScans,
    OfTheLongestCodeInScansOfTheWholePictureDecoder,
    EveryOneWritten,
    EveryOneWrittenForTheWholePictureDecoder,
}

pub fn jpeg_of_scans_of_symbols(scans: usize, symbols: ScanSymbols) -> Vec<u8> {
    const SIDE: u16 = SIDE_OF_MADE_UP_SYMBOLS;
    const BLOCKS: usize = 64 * 64;
    const BLOCKS_BETWEEN_RESTARTS: u16 = 3;
    const A_VALUE_OF_ONE_BIT: u8 = 0x01;
    const A_VALUE_OF_FIFTEEN_BITS: u8 = 0x0f;
    const END_OF_BLOCK: u8 = 0x00;
    const BYTES_WITHOUT_A_SYMBOL_LEFT: usize = 4;
    const SHORTEST_CODE: usize = 1;
    const LONGEST_CODE: usize = 16;
    let whole_picture = matches!(
        symbols,
        ScanSymbols::InScansOfTheWholePictureDecoder
            | ScanSymbols::OfTheLongestCodeInScansOfTheWholePictureDecoder
            | ScanSymbols::EveryOneWrittenForTheWholePictureDecoder
    );
    let every_one_written = matches!(
        symbols,
        ScanSymbols::EveryOneWritten | ScanSymbols::EveryOneWrittenForTheWholePictureDecoder
    );
    let of_the_longest_code = matches!(
        symbols,
        ScanSymbols::OfTheLongestCodeInFirstScans
            | ScanSymbols::OfTheLongestCodeInScansOfTheWholePictureDecoder
    );
    let value = if of_the_longest_code {
        (A_VALUE_OF_FIFTEEN_BITS, LONGEST_CODE)
    } else {
        (A_VALUE_OF_ONE_BIT, SHORTEST_CODE)
    };
    let mut out = vec![0xff, SOI];
    let mut flat_table = vec![0];
    flat_table.extend([1_u8; 64]);
    segment(&mut out, DQT, &flat_table);
    let mut frame = vec![8];
    frame.extend_from_slice(&SIDE.to_be_bytes());
    frame.extend_from_slice(&SIDE.to_be_bytes());
    frame.extend_from_slice(&[1, 1, 0x11, 0]);
    segment(&mut out, SOF_PROGRESSIVE, &frame);
    for (class_and_place, (only_symbol, length_of_its_code)) in [
        (0x00_u8, (END_OF_BLOCK, SHORTEST_CODE)),
        (0x10, value),
        (0x11, (END_OF_BLOCK, SHORTEST_CODE)),
    ] {
        let mut table = vec![class_and_place];
        table.extend(
            (SHORTEST_CODE..=LONGEST_CODE).map(|length| u8::from(length == length_of_its_code)),
        );
        table.push(only_symbol);
        segment(&mut out, DHT, &table);
    }
    let around_restarts = matches!(symbols, ScanSymbols::AroundRestarts);
    if around_restarts {
        segment(&mut out, DRI, &BLOCKS_BETWEEN_RESTARTS.to_be_bytes());
    }
    let mut coded = |header: [u8; 6], bytes_of_a_block: usize| {
        segment(&mut out, SOS, &header);
        if around_restarts {
            let intervals = BLOCKS.div_ceil(usize::from(BLOCKS_BETWEEN_RESTARTS));
            for interval in 0..intervals {
                out.extend(vec![
                    0;
                    bytes_of_a_block * usize::from(BLOCKS_BETWEEN_RESTARTS)
                ]);
                if interval + 1 < intervals {
                    out.extend([0xff, 0xd0 + (interval % 8) as u8]);
                }
            }
        } else if every_one_written {
            out.extend(vec![0; bytes_of_a_block * BLOCKS]);
        } else {
            out.extend([0; BYTES_WITHOUT_A_SYMBOL_LEFT]);
        }
        if whole_picture {
            segment(&mut out, DQT, &flat_table);
        }
    };
    coded([1, 1, 0x00, 0, 0, 0], 1);
    let refining = matches!(symbols, ScanSymbols::InRefiningScans);
    for scan in 1..scans {
        if refining && scan > 1 {
            coded([1, 1, 0x01, 1, 63, 0x10], 8);
        } else {
            coded([1, 1, 0x00, 1, 63, u8::from(refining)], 16);
        }
    }
    out.extend_from_slice(&[0xff, EOI]);
    out
}

pub fn jpeg_of_refining_scans_skipping_zeros_for_the_whole_picture_decoder(
    scans: usize,
) -> Vec<u8> {
    const SIDE: u16 = 1024;
    const BLOCKS: usize = 128 * 128;
    const SIXTEEN_ZEROS: u8 = 0xf0;
    const ONE_CODE_OF_ONE_BIT: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let flat_table = [[0_u8].as_slice(), &[1; 64]].concat();
    let side = SIDE.to_be_bytes();
    let mut out = vec![0xff, SOI];
    segment(&mut out, DQT, &flat_table);
    segment(
        &mut out,
        SOF_PROGRESSIVE,
        &[&[8], side.as_slice(), &side, &[1, 1, 0x11, 0]].concat(),
    );
    for (class_and_place, only_symbol) in [(0x00, 0), (0x10, SIXTEEN_ZEROS)] {
        segment(
            &mut out,
            DHT,
            &[
                &[class_and_place],
                ONE_CODE_OF_ONE_BIT.as_slice(),
                &[only_symbol],
            ]
            .concat(),
        );
    }
    segment(&mut out, SOS, &[1, 1, 0x00, 0, 0, 0]);
    out.extend([0; BLOCKS / 8]);
    segment(&mut out, DQT, &flat_table);
    for _ in 1..scans {
        segment(&mut out, SOS, &[1, 1, 0x00, 1, 63, 0x10]);
        out.extend([0; BLOCKS / 2]);
    }
    out.extend([0xff, EOI]);
    out
}

pub fn with_a_progressive_mark_only_the_header_walk_reads(jpeg: &[u8]) -> Vec<u8> {
    let short_application_segment = [0xff, 0xe0, 0x00, 0x06, b'J', b'F', b'I', b'F', 0xff, 0xc2];
    [&jpeg[..2], &short_application_segment[..], &jpeg[2..]].concat()
}

pub enum SegmentsPlace {
    BeforeTheFrame,
    BeforeTheSecondScan,
}

pub fn with_segments(jpeg: &[u8], segments: &[u8], place: &SegmentsPlace) -> Vec<u8> {
    let at = match place {
        SegmentsPlace::BeforeTheFrame => 2,
        SegmentsPlace::BeforeTheSecondScan => jpeg
            .windows(2)
            .enumerate()
            .filter(|(_, pair)| *pair == [0xff, SOS])
            .nth(1)
            .map(|(position, _)| position)
            .unwrap(),
    };
    [&jpeg[..at], segments, &jpeg[at..]].concat()
}

pub fn repeated_to(segment: &[u8], length: usize) -> Vec<u8> {
    segment.repeat(length.div_ceil(segment.len()))
}

pub fn segments_of_every_kind() -> Vec<(&'static str, Vec<u8>)> {
    let table = |class: u8, lengths: &[u8], symbol: u8| {
        let mut table = vec![class];
        table.extend((0..16).map(|index| lengths.get(index).copied().unwrap_or(0)));
        let symbols: usize = lengths.iter().map(|count| usize::from(*count)).sum();
        table.extend(vec![symbol; symbols]);
        table
    };
    let short_codes = table(0x10, &[1; 9], 0x11);
    let segments: [(&'static str, u8, Vec<u8>); 24] = [
        (
            "a huffman table of nine short codes",
            DHT,
            short_codes.clone(),
        ),
        (
            "huffman tables sharing segments",
            DHT,
            short_codes.repeat(1_000),
        ),
        ("a huffman table of one code", DHT, table(0x10, &[1], 0)),
        ("a huffman table of one direct code", DHT, table(0, &[1], 0)),
        ("a huffman table of no code", DHT, table(0x10, &[], 0)),
        (
            "a huffman table of 256 symbols",
            DHT,
            table(0x10, &[0, 0, 0, 0, 0, 0, 0, 200, 56], 0x11),
        ),
        ("ordinary huffman tables", DHT, huffman_tables()),
        ("no huffman table", DHT, Vec::new()),
        ("a quantisation table", DQT, quantisation_table()),
        ("no quantisation table", DQT, Vec::new()),
        ("a restart interval", DRI, vec![0, 0]),
        ("an empty comment", 0xfe, Vec::new()),
        ("a long comment", 0xfe, vec![b'x'; 60_000]),
        ("an empty first application segment", 0xe0, Vec::new()),
        ("exif", 0xe1, b"Exif\0\0a".to_vec()),
        ("xmp", 0xe1, b"http://ns.adobe.com/xap/1.0/\0a".to_vec()),
        ("a colour profile", 0xe2, b"ICC_PROFILE\0\x01\x01a".to_vec()),
        ("several pictures", 0xe2, b"MPF\0a".to_vec()),
        (
            "a gain map",
            0xe2,
            b"urn:iso:std:iso:ts:21496:-1\0\0\0\0\0".to_vec(),
        ),
        ("an empty unknown application segment", 0xe5, Vec::new()),
        ("photoshop", 0xed, b"Photoshop 3.0\0a".to_vec()),
        ("adobe", APP14, b"Adobe\0d\0\0\0\0\x01".to_vec()),
        ("a segment marked as a restart", 0xd0, Vec::new()),
        ("a segment marked as a start", SOI, Vec::new()),
    ];
    segments
        .into_iter()
        .map(|(name, marker, data)| {
            let mut bytes = Vec::new();
            segment(&mut bytes, marker, &data);
            (name, bytes)
        })
        .chain([
            ("fill bytes", vec![0xff; 1_000]),
            (
                "bytes of no segment",
                [vec![0xff, 0xfe, 0, 2], vec![1; 1_000]].concat(),
            ),
        ])
        .collect()
}
