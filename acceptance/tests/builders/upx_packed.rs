#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NrvStream {
    TwoB,
    TwoD,
    TwoE,
}

pub const NRV2B_DECOMPRESSOR: [u8; 13] = [
    0x11, 0xdb, 0x11, 0xc9, 0x01, 0xdb, 0x75, 0x07, 0x8b, 0x1e, 0x83, 0xee, 0xfc,
];
pub const NRV2D_DECOMPRESSOR: [u8; 13] = [
    0x83, 0xf0, 0xff, 0x74, 0x78, 0xd1, 0xf8, 0x89, 0xc5, 0xeb, 0x0b, 0x01, 0xdb,
];
pub const NRV2E_DECOMPRESSOR: [u8; 13] = [
    0xeb, 0x52, 0x31, 0xc9, 0x83, 0xe8, 0x03, 0x72, 0x11, 0xc1, 0xe0, 0x08, 0x8a,
];
pub const LZMA_DECOMPRESSOR: [u8; 20] = [
    0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03, 0x03, 0x00, 0x02, 0x00, 0x90, 0x90, 0x90, 0x90,
    0x90, 0x55, 0x57, 0x56,
];

pub const LATER_LZMA_DECOMPRESSOR: [u8; 19] = [
    0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03, 0x03, 0x00, 0x02, 0x00, 0x55, 0x57, 0x56, 0x53,
    0x83, 0xec, 0x7c,
];
pub const LZMA_READING_PROPERTIES_START: [u8; 8] = [0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03];
pub const LZMA_READING_PROPERTIES_END: [u8; 8] = [0x90, 0x90, 0x90, 0x55, 0x57, 0x56, 0x53, 0x83];
const LZMA_READING_PROPERTIES_START_AT: usize = 0x39;
const LZMA_READING_PROPERTIES_END_AT: usize = 0x45;
const LZMA_READ_OUTPUT_LENGTH_AT: usize = 0x2b;
const LZMA_READ_PROPERTIES_AT: usize = 0x41;
const UPX_LZMA_HEADER: [u8; 2] = [0x5d, 0x00];

const DECOMPRESSOR_NAMED_AT: usize = 0x69;
const LZMA_DECOMPRESSOR_AT: usize = 0x2f;
const LZMA_OUTPUT_LENGTH_AT: usize = 0x21;
const FAR_FOR_2B: usize = 0xd00;
const FAR_FOR_2D_AND_2E: usize = 0x500;
const LONGEST_MATCH: usize = 0x200;
const NEAREST_WINDOW: usize = 0x1000;
const END_OF_STREAM: u32 = 0x00ff_ffff;

impl NrvStream {
    const fn far(self) -> usize {
        match self {
            Self::TwoB => FAR_FOR_2B,
            Self::TwoD | Self::TwoE => FAR_FOR_2D_AND_2E,
        }
    }

    const fn length_added(self, distance: usize) -> usize {
        let far = if distance > self.far() { 1 } else { 0 };
        match self {
            Self::TwoB | Self::TwoD => 1 + far,
            Self::TwoE => 2 + far,
        }
    }

    const fn shortest_match(self, distance: usize) -> usize {
        match self {
            Self::TwoB | Self::TwoD => self.length_added(distance) + 1,
            Self::TwoE => self.length_added(distance),
        }
    }
}

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    tag_at: usize,
    tag: u32,
    bits_used: u32,
}

impl BitWriter {
    fn bit(&mut self, set: bool) {
        if self.bits_used == 0 {
            self.tag_at = self.out.len();
            self.out.extend_from_slice(&[0; 4]);
        }
        if set {
            self.tag |= 1 << (31 - self.bits_used);
        }
        self.bits_used += 1;
        self.flush_tag();
        if self.bits_used == 32 {
            self.bits_used = 0;
            self.tag = 0;
        }
    }

    fn flush_tag(&mut self) {
        self.out[self.tag_at..self.tag_at + 4].copy_from_slice(&self.tag.to_le_bytes());
    }

    fn byte(&mut self, byte: u8) {
        self.out.push(byte);
    }

    fn gamma_2b(&mut self, value: u32) {
        assert!(value >= 2);
        let mut steps = Vec::new();
        let mut rest = value;
        while rest > 1 {
            steps.push(rest & 1 == 1);
            rest >>= 1;
        }
        for (index, data) in steps.iter().rev().enumerate() {
            self.bit(*data);
            self.bit(index + 1 == steps.len());
        }
    }

    fn gamma_2d(&mut self, value: u32) {
        assert!(value >= 2);
        let mut groups = Vec::new();
        let last_data = value & 1 == 1;
        let mut before = value >> 1;
        while before > 1 {
            let carried = before & 1 == 1;
            let continued = (before >> 1) + 1;
            groups.push((continued & 1 == 1, carried));
            before = continued >> 1;
        }
        for (data, carried) in groups.iter().rev() {
            self.bit(*data);
            self.bit(false);
            self.bit(*carried);
        }
        self.bit(last_data);
        self.bit(true);
    }
}

#[must_use]
pub fn nrv2b_run_cut_short(byte: u8, length: u32) -> Vec<u8> {
    let mut writer = BitWriter::default();
    writer.bit(true);
    writer.byte(byte);
    writer.bit(false);
    writer.gamma_2b(3);
    writer.byte(0);
    writer.bit(false);
    writer.bit(false);
    writer.gamma_2b(length - 1 - u32::try_from(NrvStream::TwoB.length_added(1)).unwrap() - 2);
    writer.out
}

#[must_use]
pub fn nrv2b_with_a_run(before: &[u8], run_byte: u8, run_length: usize, after: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter::default();
    for byte in before.iter().chain([run_byte].iter()) {
        writer.bit(true);
        writer.byte(*byte);
    }
    writer.bit(false);
    match_of(NrvStream::TwoB, &mut writer, 1, run_length - 1, None);
    for byte in after {
        writer.bit(true);
        writer.byte(*byte);
    }
    writer.bit(false);
    writer.gamma_2b(END_OF_STREAM + 3);
    writer.byte(0xff);
    writer.out
}

#[must_use]
pub fn nrv_compressed(stream: NrvStream, plain: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter::default();
    let mut last_distance = None;
    let mut at = 0;
    while at < plain.len() {
        if let Some((distance, length)) = longest_match(stream, plain, at) {
            writer.bit(false);
            match_of(stream, &mut writer, distance, length, last_distance);
            last_distance = Some(distance);
            at += length;
        } else {
            writer.bit(true);
            writer.byte(plain[at]);
            at += 1;
        }
    }
    writer.bit(false);
    match stream {
        NrvStream::TwoB => writer.gamma_2b(END_OF_STREAM + 3),
        NrvStream::TwoD | NrvStream::TwoE => writer.gamma_2d(END_OF_STREAM + 3),
    }
    writer.byte(0xff);
    writer.out
}

fn longest_match(stream: NrvStream, plain: &[u8], at: usize) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for distance in 1..=at.min(NEAREST_WINDOW) {
        let length = (0..LONGEST_MATCH.min(plain.len() - at))
            .take_while(|offset| plain[at + offset] == plain[at + offset - distance])
            .count();
        if length > stream.shortest_match(distance)
            && best.is_none_or(|(_, longest)| length > longest)
        {
            best = Some((distance, length));
        }
    }
    best
}

fn match_of(
    stream: NrvStream,
    writer: &mut BitWriter,
    distance: usize,
    length: usize,
    last_distance: Option<usize>,
) {
    let code = u32::try_from(length - stream.length_added(distance)).unwrap();
    let reused = last_distance == Some(distance);
    match stream {
        NrvStream::TwoB => {
            if reused {
                writer.gamma_2b(2);
            } else {
                let coded = u32::try_from(distance - 1).unwrap();
                writer.gamma_2b((coded >> 8) + 3);
                writer.byte(u8::try_from(coded & 0xff).unwrap());
            }
            if code <= 3 {
                writer.bit(code & 2 == 2);
                writer.bit(code & 1 == 1);
            } else {
                writer.bit(false);
                writer.bit(false);
                writer.gamma_2b(code - 2);
            }
        }
        NrvStream::TwoD | NrvStream::TwoE => {
            let (first, rest): (bool, Vec<Coded>) = length_code(stream, code);
            if reused {
                writer.gamma_2d(2);
                writer.bit(first);
            } else {
                let coded = u32::try_from(2 * distance - 1).unwrap() - u32::from(first);
                writer.gamma_2d((coded >> 8) + 3);
                writer.byte(u8::try_from(coded & 0xff).unwrap());
            }
            for coded in rest {
                match coded {
                    Coded::Bit(bit) => writer.bit(bit),
                    Coded::Gamma(value) => writer.gamma_2b(value),
                }
            }
        }
    }
}

enum Coded {
    Bit(bool),
    Gamma(u32),
}

fn length_code(stream: NrvStream, code: u32) -> (bool, Vec<Coded>) {
    match (stream, code) {
        (NrvStream::TwoE, 0 | 1) => (true, vec![Coded::Bit(code == 1)]),
        (NrvStream::TwoE, 2 | 3) => (false, vec![Coded::Bit(true), Coded::Bit(code == 3)]),
        (NrvStream::TwoE, _) => (false, vec![Coded::Bit(false), Coded::Gamma(code - 2)]),
        (_, 1..=3) => (code & 2 == 2, vec![Coded::Bit(code & 1 == 1)]),
        (_, _) => (false, vec![Coded::Bit(false), Coded::Gamma(code - 2)]),
    }
}

pub enum Decompressor {
    Named(NrvStream),
    Lzma { output_length: u32 },
    LzmaReadingProperties { output_length: u32, properties: u32 },
    LaterLzma { output_length: u32 },
    Unnamed,
}

#[must_use]
pub fn lzma_compressed(plain: &[u8], literal_context_bits: u32, position_bits: u32) -> Vec<u8> {
    lzma_stream(plain, literal_context_bits, position_bits, false)
}

#[must_use]
pub fn lzma_compressed_with_an_end_marker(plain: &[u8]) -> Vec<u8> {
    lzma_stream(plain, 3, 2, true)
}

fn lzma_stream(
    plain: &[u8],
    literal_context_bits: u32,
    position_bits: u32,
    end_marker: bool,
) -> Vec<u8> {
    use std::io::Write as _;
    let mut options = lzma_rust2::LzmaOptions::with_preset(6);
    options.dict_size = 1 << 16;
    options.lc = literal_context_bits;
    options.lp = 0;
    options.pb = position_bits;
    let mut writer =
        lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, end_marker).unwrap();
    writer.write_all(plain).unwrap();
    let mut packed = UPX_LZMA_HEADER.to_vec();
    packed.extend(writer.finish().unwrap());
    packed
}

pub struct UpxPacked {
    pub packed: Vec<u8>,
    pub decompressor: Decompressor,
    pub room_in_memory: u32,
    pub packed_room_in_memory: Option<u32>,
    pub wide: bool,
    pub bytes_after_the_entry_point: Option<usize>,
    pub skew: usize,
    pub import_pointer: Option<u32>,
    pub packed_address: Option<u32>,
    pub file_alignment: Option<u32>,
    pub packed_bytes_in_the_file: Option<u32>,
    pub entry_point_address: Option<u32>,
    pub image_base: Option<u32>,
}

const NEW_HEADER_AT: usize = 0x80;
const HEADERS_BYTES: usize = 0x400;
const FILE_ALIGNMENT: usize = 0x200;
const SECTION_ALIGNMENT: u32 = 0x1000;
const UNPACKED_AT: u32 = 0x1000;
const IMAGE_BASE: u32 = 0x0040_0000;
const ENTRY_CODE_BYTES: usize = 0x200;
const SKEW_FILLER: u8 = 0x90;
const PACKED_DATA_ADDRESS_AT: usize = 2;
const NRV2B_IMPORT_POINTER_AT: usize = 0x108;
const LOAD_IMPORTS: [u8; 2] = [0x8d, 0xbe];

impl UpxPacked {
    #[must_use]
    pub fn packed_data_length(&self) -> u32 {
        let entry_at_in_data = (self.skew + self.packed.len()).next_multiple_of(16);
        u32::try_from((entry_at_in_data + ENTRY_CODE_BYTES).next_multiple_of(FILE_ALIGNMENT))
            .unwrap()
    }

    #[must_use]
    pub fn room_in_memory_together(&self) -> u32 {
        self.room_in_memory
            + self.packed_room_in_memory.unwrap_or_else(|| {
                self.packed_data_length()
                    .next_multiple_of(SECTION_ALIGNMENT)
            })
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut data = vec![SKEW_FILLER; self.skew];
        data.extend_from_slice(&self.packed);
        let entry_at_in_data = data.len().next_multiple_of(16);
        data.resize(entry_at_in_data, 0);
        let packed_at = self
            .packed_address
            .unwrap_or(UNPACKED_AT + self.room_in_memory);
        data.extend(self.entry_code(packed_at));
        let raw_size = data.len().next_multiple_of(FILE_ALIGNMENT);
        data.resize(raw_size, 0);
        let packed_room = self.packed_room_in_memory.unwrap_or_else(|| {
            u32::try_from(raw_size)
                .unwrap()
                .next_multiple_of(SECTION_ALIGNMENT)
        });
        let entry_point = self
            .entry_point_address
            .unwrap_or(packed_at + u32::try_from(entry_at_in_data).unwrap());
        let mut file = self.headers(packed_room, packed_at, entry_point, raw_size);
        file.extend(data);
        if let Some(kept) = self.bytes_after_the_entry_point {
            file.truncate(HEADERS_BYTES + entry_at_in_data + kept);
        }
        file
    }

    fn image_base(&self) -> u32 {
        self.image_base.unwrap_or(IMAGE_BASE)
    }

    fn entry_code(&self, packed_at: u32) -> Vec<u8> {
        let mut code = vec![0u8; ENTRY_CODE_BYTES];
        code[0] = 0x60;
        code[1] = 0xbe;
        let packed_data_address = self
            .image_base()
            .wrapping_add(packed_at)
            .wrapping_add(u32::try_from(self.skew).unwrap());
        code[PACKED_DATA_ADDRESS_AT..PACKED_DATA_ADDRESS_AT + 4]
            .copy_from_slice(&packed_data_address.to_le_bytes());
        if let Some(pointer) = self.import_pointer {
            code[NRV2B_IMPORT_POINTER_AT - 2..NRV2B_IMPORT_POINTER_AT]
                .copy_from_slice(&LOAD_IMPORTS);
            code[NRV2B_IMPORT_POINTER_AT..NRV2B_IMPORT_POINTER_AT + 4]
                .copy_from_slice(&pointer.to_le_bytes());
        }
        match &self.decompressor {
            Decompressor::Named(stream) => {
                let named = match stream {
                    NrvStream::TwoB => NRV2B_DECOMPRESSOR,
                    NrvStream::TwoD => NRV2D_DECOMPRESSOR,
                    NrvStream::TwoE => NRV2E_DECOMPRESSOR,
                };
                code[DECOMPRESSOR_NAMED_AT..DECOMPRESSOR_NAMED_AT + named.len()]
                    .copy_from_slice(&named);
            }
            Decompressor::Lzma { output_length } => {
                code[LZMA_OUTPUT_LENGTH_AT..LZMA_OUTPUT_LENGTH_AT + 4]
                    .copy_from_slice(&output_length.to_le_bytes());
                code[LZMA_DECOMPRESSOR_AT..LZMA_DECOMPRESSOR_AT + LZMA_DECOMPRESSOR.len()]
                    .copy_from_slice(&LZMA_DECOMPRESSOR);
            }
            Decompressor::LzmaReadingProperties {
                output_length,
                properties,
            } => {
                code[LZMA_READ_OUTPUT_LENGTH_AT..LZMA_READ_OUTPUT_LENGTH_AT + 4]
                    .copy_from_slice(&output_length.to_le_bytes());
                code[LZMA_READ_PROPERTIES_AT..LZMA_READ_PROPERTIES_AT + 4]
                    .copy_from_slice(&properties.to_le_bytes());
                code[LZMA_READING_PROPERTIES_START_AT..LZMA_READING_PROPERTIES_START_AT + 8]
                    .copy_from_slice(&LZMA_READING_PROPERTIES_START);
                code[LZMA_READING_PROPERTIES_END_AT..LZMA_READING_PROPERTIES_END_AT + 8]
                    .copy_from_slice(&LZMA_READING_PROPERTIES_END);
            }
            Decompressor::LaterLzma { output_length } => {
                code[LZMA_OUTPUT_LENGTH_AT..LZMA_OUTPUT_LENGTH_AT + 4]
                    .copy_from_slice(&output_length.to_le_bytes());
                code[LZMA_DECOMPRESSOR_AT..LZMA_DECOMPRESSOR_AT + LATER_LZMA_DECOMPRESSOR.len()]
                    .copy_from_slice(&LATER_LZMA_DECOMPRESSOR);
            }
            Decompressor::Unnamed => {}
        }
        code
    }

    fn headers(&self, packed_room: u32, packed_at: u32, entry_point: u32, raw: usize) -> Vec<u8> {
        let optional_bytes: usize = if self.wide { 0xf0 } else { 0xe0 };
        let mut headers = vec![0u8; HEADERS_BYTES];
        let mut put =
            |at: usize, field: &[u8]| headers[at..at + field.len()].copy_from_slice(field);
        put(0, b"MZ");
        put(0x3c, &u32::try_from(NEW_HEADER_AT).unwrap().to_le_bytes());
        put(NEW_HEADER_AT, b"PE\0\0");
        let file_header = NEW_HEADER_AT + 4;
        put(file_header, &0x14cu16.to_le_bytes());
        put(file_header + 2, &2u16.to_le_bytes());
        put(
            file_header + 16,
            &u16::try_from(optional_bytes).unwrap().to_le_bytes(),
        );
        put(file_header + 18, &0x0102u16.to_le_bytes());
        let optional = file_header + 20;
        let image_end = packed_at.wrapping_add(packed_room);
        if self.wide {
            put(optional, &0x20bu16.to_le_bytes());
            put(optional + 24, &u64::from(self.image_base()).to_le_bytes());
            put(optional + 108, &16u32.to_le_bytes());
        } else {
            put(optional, &0x10bu16.to_le_bytes());
            put(optional + 28, &self.image_base().to_le_bytes());
            put(optional + 92, &16u32.to_le_bytes());
        }
        put(optional + 16, &entry_point.to_le_bytes());
        put(optional + 32, &SECTION_ALIGNMENT.to_le_bytes());
        put(
            optional + 36,
            &self
                .file_alignment
                .unwrap_or_else(|| u32::try_from(FILE_ALIGNMENT).unwrap())
                .to_le_bytes(),
        );
        put(optional + 56, &image_end.to_le_bytes());
        put(
            optional + 60,
            &u32::try_from(HEADERS_BYTES).unwrap().to_le_bytes(),
        );
        put(optional + 68, &2u16.to_le_bytes());
        let table = optional + optional_bytes;
        let sections: [(&[u8], u32, u32, u32, u32); 2] = [
            (b"UPX0", self.room_in_memory, UNPACKED_AT, 0, 0),
            (
                b"UPX1",
                packed_room,
                packed_at,
                self.packed_bytes_in_the_file
                    .unwrap_or_else(|| u32::try_from(raw).unwrap()),
                u32::try_from(HEADERS_BYTES).unwrap(),
            ),
        ];
        for (index, (name, virtual_size, address, raw_size, raw_at)) in sections.iter().enumerate()
        {
            let at = table + index * 40;
            put(at, name);
            put(at + 8, &virtual_size.to_le_bytes());
            put(at + 12, &address.to_le_bytes());
            put(at + 16, &raw_size.to_le_bytes());
            put(at + 20, &raw_at.to_le_bytes());
            put(at + 36, &0xe000_0080u32.to_le_bytes());
        }
        headers
    }
}

pub struct UnpackedSection {
    pub address: u32,
    pub size_in_memory: u32,
    pub bytes: Vec<u8>,
}

#[must_use]
pub fn unpacked_program(sections: &[UnpackedSection], header_at: usize, length: usize) -> Vec<u8> {
    let mut unpacked = vec![0u8; length];
    for section in sections {
        let at = usize::try_from(section.address - UNPACKED_AT).unwrap();
        unpacked[at..at + section.bytes.len()].copy_from_slice(&section.bytes);
    }
    let mut put = |at: usize, field: &[u8]| unpacked[at..at + field.len()].copy_from_slice(field);
    put(header_at, b"PE\0\0");
    put(header_at + 4, &0x14cu16.to_le_bytes());
    put(
        header_at + 6,
        &u16::try_from(sections.len()).unwrap().to_le_bytes(),
    );
    put(header_at + 8, &0x1234_5678u32.to_le_bytes());
    put(header_at + 20, &0xe0u16.to_le_bytes());
    put(header_at + 22, &0x0102u16.to_le_bytes());
    let optional = header_at + 24;
    put(optional, &0x10bu16.to_le_bytes());
    put(optional + 16, &UNPACKED_AT.to_le_bytes());
    put(optional + 28, &IMAGE_BASE.to_le_bytes());
    put(optional + 32, &SECTION_ALIGNMENT.to_le_bytes());
    put(
        optional + 36,
        &u32::try_from(FILE_ALIGNMENT).unwrap().to_le_bytes(),
    );
    put(optional + 60, &0x400u32.to_le_bytes());
    put(optional + 92, &16u32.to_le_bytes());
    for (index, section) in sections.iter().enumerate() {
        let at = header_at + 0xf8 + index * 40;
        put(at, format!(".s{index}").as_bytes());
        put(at + 8, &section.size_in_memory.to_le_bytes());
        put(at + 12, &section.address.to_le_bytes());
        put(at + 16, &section.size_in_memory.to_le_bytes());
        put(at + 36, &0x6000_0020u32.to_le_bytes());
    }
    unpacked
}
