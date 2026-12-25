pub const NOTICE: &[u8] = b"(This file must be converted with BinHex 4.0)";
pub const CHARACTERS: &[u8; 64] =
    b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";
pub const RUN_MARKER: u8 = 0x90;
pub const LINE_CHARACTERS: usize = 64;
const SHORTEST_RUN_COMPRESSED: usize = 4;
const LONGEST_RUN: usize = 255;
const CHECK_POLYNOMIAL: u16 = 0x1021;
const FILE_TYPE: &[u8; 4] = b"TEXT";
const CREATOR: &[u8; 4] = b"ttxt";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnd {
    CarriageReturn,
    LineFeed,
    Both,
}

impl LineEnd {
    #[must_use]
    pub const fn bytes(self) -> &'static [u8] {
        match self {
            Self::CarriageReturn => b"\r",
            Self::LineFeed => b"\n",
            Self::Both => b"\r\n",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    Compressed,
    WrittenOut,
}

#[derive(Debug, Clone)]
pub struct BinHexFile {
    pub name: Vec<u8>,
    pub data_fork: Vec<u8>,
    pub resource_fork: Vec<u8>,
    pub declared_data_fork: u32,
    pub declared_resource_fork: u32,
    pub runs: Runs,
    pub line_end: LineEnd,
    pub text_before: Vec<u8>,
    pub text_after: Vec<u8>,
    pub is_closed: bool,
}

fn declared(fork: &[u8]) -> u32 {
    u32::try_from(fork.len()).unwrap_or(u32::MAX)
}

impl BinHexFile {
    #[must_use]
    pub fn holding(data_fork: &[u8], resource_fork: &[u8]) -> Self {
        Self {
            name: b"a file".to_vec(),
            data_fork: data_fork.to_vec(),
            resource_fork: resource_fork.to_vec(),
            declared_data_fork: declared(data_fork),
            declared_resource_fork: declared(resource_fork),
            runs: Runs::Compressed,
            line_end: LineEnd::LineFeed,
            text_before: Vec::new(),
            text_after: Vec::new(),
            is_closed: true,
        }
    }

    #[must_use]
    pub fn header(&self) -> Vec<u8> {
        let mut header = vec![u8::try_from(self.name.len()).unwrap_or(u8::MAX)];
        header.extend_from_slice(&self.name);
        header.push(0);
        header.extend_from_slice(FILE_TYPE);
        header.extend_from_slice(CREATOR);
        header.extend_from_slice(&[0, 0]);
        header.extend(self.declared_data_fork.to_be_bytes());
        header.extend(self.declared_resource_fork.to_be_bytes());
        followed_by_its_check(&header)
    }

    #[must_use]
    pub fn stream_bytes(&self) -> Vec<u8> {
        [
            self.header(),
            followed_by_its_check(&self.data_fork),
            followed_by_its_check(&self.resource_fork),
        ]
        .concat()
    }

    #[must_use]
    pub fn stream(&self) -> Vec<u8> {
        let mut stream = stream_of(&self.stream_bytes(), self.runs, self.line_end);
        if !self.is_closed {
            stream.pop();
        }
        stream
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut file = self.text_before.clone();
        file.extend(notice_line(self.line_end));
        file.extend(self.stream());
        file.extend_from_slice(self.line_end.bytes());
        file.extend_from_slice(&self.text_after);
        file
    }
}

#[must_use]
pub fn notice_line(line_end: LineEnd) -> Vec<u8> {
    [NOTICE, line_end.bytes(), line_end.bytes()].concat()
}

#[must_use]
pub fn check_of(bytes: &[u8]) -> u16 {
    bytes.iter().fold(0, |check, byte| {
        (0..8).fold(check ^ (u16::from(*byte) << 8), |check, _| {
            let carried = if check & 0x8000 == 0 {
                0
            } else {
                CHECK_POLYNOMIAL
            };
            (check << 1) ^ carried
        })
    })
}

#[must_use]
pub fn followed_by_its_check(section: &[u8]) -> Vec<u8> {
    let mut checked = section.to_vec();
    checked.extend(check_of(section).to_be_bytes());
    checked
}

#[must_use]
pub fn run_encoded(bytes: &[u8], runs: Runs) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(bytes.len());
    for same in bytes.chunk_by(|first, second| first == second) {
        for run in same.chunks(LONGEST_RUN) {
            let Some(byte) = run.first() else {
                continue;
            };
            let is_compressed = runs == Runs::Compressed && run.len() >= SHORTEST_RUN_COMPRESSED;
            let written = if is_compressed { 1 } else { run.len() };
            for _ in 0..written {
                encoded.push(*byte);
                if *byte == RUN_MARKER {
                    encoded.push(0);
                }
            }
            if is_compressed {
                encoded.extend([RUN_MARKER, u8::try_from(run.len()).unwrap_or(u8::MAX)]);
            }
        }
    }
    encoded
}

#[must_use]
pub fn six_bit_characters(bytes: &[u8]) -> Vec<u8> {
    let mut characters = Vec::with_capacity(bytes.len().saturating_mul(4).div_ceil(3));
    let mut bits = 0u32;
    let mut held = 0u32;
    let mut write = |sextet: u32| {
        let place = usize::try_from(sextet & 0x3f).unwrap_or(0);
        characters.extend(CHARACTERS.get(place));
    };
    for byte in bytes {
        bits = (bits << 8) | u32::from(*byte);
        held = held.saturating_add(8);
        while held >= 6 {
            held = held.saturating_sub(6);
            write(bits >> held);
        }
    }
    if held > 0 {
        write(bits << 6u32.saturating_sub(held));
    }
    characters
}

#[must_use]
pub fn in_lines(text: &[u8], line_end: LineEnd) -> Vec<u8> {
    text.chunks(LINE_CHARACTERS)
        .collect::<Vec<_>>()
        .join(line_end.bytes())
}

#[must_use]
pub fn stream_of(stream_bytes: &[u8], runs: Runs, line_end: LineEnd) -> Vec<u8> {
    let mut text = b":".to_vec();
    text.extend(six_bit_characters(&run_encoded(stream_bytes, runs)));
    text.push(b':');
    in_lines(&text, line_end)
}
