const COPY: u64 = 0x00;
const LZMA2: u64 = 0x21;
const LZMA: u64 = 0x03_01_01;
const PPMD: u64 = 0x03_04_01;
const X86_BRANCHES: u64 = 0x03_03_01_03;
const X86_BRANCHES_IN_FOUR_STREAMS: u64 = 0x03_03_01_1b;
const ARM_BRANCHES: u64 = 0x03_03_05_01;
const AES: u64 = 0x06_f1_07_01;
const LZMA_PROPERTIES_BYTES: usize = 5;
const LZMA_LARGEST_PROPERTIES: u8 = 9 * 5 * 5;
const LZMA2_LARGEST_DICTIONARY_PROPERTY: u8 = 40;
const FOUR_STREAM_PACK_STREAMS: [u32; 4] = [2, 6, 1, 0];
const FOUR_STREAM_BIND_PAIRS: [(u32, u32); 3] = [(5, 0), (4, 1), (3, 2)];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coder {
    pub method: u64,
    pub in_streams: u32,
    pub out_streams: u32,
    pub properties: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    pub coders: Vec<Coder>,
    pub bind_pairs: Vec<(u32, u32)>,
    pub pack_streams: Vec<u32>,
    pub unpack_sizes: Vec<u64>,
    pub check: Option<u32>,
    pub unpack_stream_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoding {
    Decoded(Plan),
    Fails,
    Encrypted,
    NotDecodedByDebar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub main: MainCoder,
    pub branches: Option<BranchFilter>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainCoder {
    Copy,
    Lzma { properties: u8 },
    Lzma2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchFilter {
    X86,
    Arm,
}

impl Folder {
    pub fn out_streams(&self) -> u32 {
        self.coders.iter().map(|coder| coder.out_streams).sum()
    }

    pub fn unpack_size(&self) -> u64 {
        (0..self.out_streams())
            .rev()
            .find(|stream| self.bind_pairs.iter().all(|(_, bound)| bound != stream))
            .and_then(|stream| usize::try_from(stream).ok())
            .and_then(|stream| self.unpack_sizes.get(stream))
            .copied()
            .unwrap_or(0)
    }

    pub fn decoding(&self) -> Decoding {
        let Some(first) = self.coders.first() else {
            return Decoding::Fails;
        };
        if self.coders.len() > 4 {
            return Decoding::Fails;
        }
        if first.method == AES {
            return Decoding::Encrypted;
        }
        let Some(main) = main_method(first) else {
            return Decoding::Fails;
        };
        match self.coders.as_slice() {
            [_] if self.pack_streams == [0] && self.bind_pairs.is_empty() => {
                decoded(main, first, None)
            }
            [_, second]
                if self.pack_streams == [0]
                    && self.bind_pairs == [(1, 0)]
                    && second.in_streams == 1
                    && second.out_streams == 1 =>
            {
                match second.method {
                    X86_BRANCHES => decoded(main, first, Some(BranchFilter::X86)),
                    ARM_BRANCHES => decoded(main, first, Some(BranchFilter::Arm)),
                    _ => Decoding::Fails,
                }
            }
            [_, second, third, fourth]
                if main_method(second).is_some()
                    && main_method(third).is_some()
                    && fourth.method == X86_BRANCHES_IN_FOUR_STREAMS
                    && fourth.in_streams == 4
                    && fourth.out_streams == 1
                    && self.pack_streams == FOUR_STREAM_PACK_STREAMS
                    && self.bind_pairs == FOUR_STREAM_BIND_PAIRS =>
            {
                Decoding::NotDecodedByDebar
            }
            _ => Decoding::Fails,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainMethod {
    Copy,
    Lzma,
    Lzma2,
    Ppmd,
}

fn main_method(coder: &Coder) -> Option<MainMethod> {
    if coder.in_streams != 1 || coder.out_streams != 1 {
        return None;
    }
    match coder.method {
        COPY => Some(MainMethod::Copy),
        LZMA => Some(MainMethod::Lzma),
        LZMA2 => Some(MainMethod::Lzma2),
        PPMD => Some(MainMethod::Ppmd),
        _ => None,
    }
}

fn decoded(method: MainMethod, coder: &Coder, branches: Option<BranchFilter>) -> Decoding {
    let main = match method {
        MainMethod::Copy => MainCoder::Copy,
        MainMethod::Lzma => match coder.properties.first() {
            Some(properties)
                if coder.properties.len() >= LZMA_PROPERTIES_BYTES
                    && *properties < LZMA_LARGEST_PROPERTIES =>
            {
                MainCoder::Lzma {
                    properties: *properties,
                }
            }
            Some(_) | None => return Decoding::Fails,
        },
        MainMethod::Lzma2 => match coder.properties.as_slice() {
            [dictionary] if *dictionary <= LZMA2_LARGEST_DICTIONARY_PROPERTY => MainCoder::Lzma2,
            _ => return Decoding::Fails,
        },
        MainMethod::Ppmd => return Decoding::NotDecodedByDebar,
    };
    Decoding::Decoded(Plan { main, branches })
}
