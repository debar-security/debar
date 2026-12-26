use crate::lzma2_decoder::lzma2_dictionary;
use crate::seven_zip::methods::{
    AES, ARM_BRANCHES, COPY, LZMA, LZMA_PROPERTIES_BYTES, LZMA2, PPMD, PPMD_PROPERTIES_BYTES,
    X86_BRANCHES, X86_BRANCHES_IN_FOUR_STREAMS,
};
use crate::seven_zip::opening::LARGEST_ALLOCATION;

const LZMA_LARGEST_PROPERTIES: u8 = 9 * 5 * 5;
const PPMD_SMALLEST_ORDER: u8 = 2;
const PPMD_LARGEST_ORDER: u8 = 64;
const PPMD_SMALLEST_MEMORY: u32 = 2048;
const PPMD_LARGEST_MEMORY: u32 = u32::MAX - 36;
const FOUR_STREAM_PACK_STREAMS: [u32; 4] = [2, 6, 1, 0];
const FOUR_STREAM_BIND_PAIRS: [(u32, u32); 3] = [(5, 0), (4, 1), (3, 2)];
const PPMD_MODEL_ALIGNMENT: u64 = 4;
const PPMD_MODEL_ALIGNMENT_MASK: u64 = 3;
const PPMD_MODEL_UNIT_BYTES: u64 = 12;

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
    DecodedInFourStreams(FourStreamPlan),
    Fails,
    Encrypted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub main: MainCoder,
    pub branches: Option<BranchFilter>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FourStreamPlan {
    pub jumps: MainCoder,
    pub calls: MainCoder,
    pub main: MainCoder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainCoder {
    Copy,
    Lzma { properties: u8, dictionary: u32 },
    Lzma2 { dictionary: u32 },
    Ppmd { order: u8, memory: u32 },
}

impl MainCoder {
    pub fn model_memory(self) -> u64 {
        match self {
            Self::Ppmd { memory, .. } => u64::from(memory),
            Self::Copy | Self::Lzma { .. } | Self::Lzma2 { .. } => 0,
        }
    }
}

impl Decoding {
    pub fn model_memory(&self) -> u64 {
        match self {
            Self::Decoded(plan) => plan.model_memory(),
            Self::DecodedInFourStreams(plan) => plan.model_memory(),
            Self::Fails | Self::Encrypted => 0,
        }
    }
}

impl Plan {
    pub fn model_memory(self) -> u64 {
        self.main.model_memory()
    }
}

impl FourStreamPlan {
    pub fn model_memory(self) -> u64 {
        [self.jumps, self.calls, self.main]
            .into_iter()
            .map(MainCoder::model_memory)
            .fold(0u64, u64::saturating_add)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchFilter {
    X86,
    Arm,
}

pub fn streams_left_unbound(
    streams: u32,
    bound: impl Iterator<Item = u32>,
) -> impl Iterator<Item = u32> {
    let mut unbound = vec![true; usize::try_from(streams).unwrap_or(0)];
    for stream in bound {
        if let Some(unbound) = usize::try_from(stream)
            .ok()
            .and_then(|stream| unbound.get_mut(stream))
        {
            *unbound = false;
        }
    }
    (0u32..)
        .zip(unbound)
        .filter_map(|(stream, unbound)| unbound.then_some(stream))
}

impl Folder {
    pub fn out_streams(&self) -> u32 {
        self.coders.iter().map(|coder| coder.out_streams).sum()
    }

    pub fn unpack_size(&self) -> u64 {
        streams_left_unbound(
            self.out_streams(),
            self.bind_pairs.iter().map(|(_, bound)| *bound),
        )
        .last()
        .and_then(|stream| usize::try_from(stream).ok())
        .and_then(|stream| self.unpack_sizes.get(stream))
        .copied()
        .unwrap_or(0)
    }

    pub fn sizes_contradict(&self) -> bool {
        matches!(self.decoding(), Decoding::Decoded(_))
            && self
                .unpack_sizes
                .iter()
                .any(|size| *size != self.unpack_size())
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
                if fourth.method == X86_BRANCHES_IN_FOUR_STREAMS
                    && fourth.in_streams == 4
                    && fourth.out_streams == 1
                    && self.pack_streams == FOUR_STREAM_PACK_STREAMS
                    && self.bind_pairs == FOUR_STREAM_BIND_PAIRS =>
            {
                let (Some(calls), Some(main_of_the_third)) =
                    (main_method(second), main_method(third))
                else {
                    return Decoding::Fails;
                };
                if !self.four_streams_fit() {
                    return Decoding::Fails;
                }
                match (
                    main_coder(main, first),
                    main_coder(calls, second),
                    main_coder(main_of_the_third, third),
                ) {
                    (Some(jumps), Some(calls), Some(main)) => {
                        Decoding::DecodedInFourStreams(FourStreamPlan { jumps, calls, main })
                    }
                    _ => Decoding::Fails,
                }
            }
            _ => Decoding::Fails,
        }
    }
}

impl Folder {
    fn four_streams_fit(&self) -> bool {
        let [jumps, calls, main, ..] = self.unpack_sizes.as_slice() else {
            return false;
        };
        *jumps <= LARGEST_ALLOCATION && *calls <= LARGEST_ALLOCATION && *main <= self.unpack_size()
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
    match main_coder(method, coder) {
        Some(main) => Decoding::Decoded(Plan { main, branches }),
        None => Decoding::Fails,
    }
}

fn main_coder(method: MainMethod, coder: &Coder) -> Option<MainCoder> {
    match method {
        MainMethod::Copy => Some(MainCoder::Copy),
        MainMethod::Lzma => match coder.properties.get(..LZMA_PROPERTIES_BYTES) {
            Some(&[properties, d0, d1, d2, d3]) if properties < LZMA_LARGEST_PROPERTIES => {
                Some(MainCoder::Lzma {
                    properties,
                    dictionary: u32::from_le_bytes([d0, d1, d2, d3]),
                })
            }
            Some(_) | None => None,
        },
        MainMethod::Lzma2 => match coder.properties.as_slice() {
            [property] => {
                lzma2_dictionary(*property).map(|dictionary| MainCoder::Lzma2 { dictionary })
            }
            _ => None,
        },
        MainMethod::Ppmd => match coder.properties.as_slice() {
            [order, memory @ ..] if coder.properties.len() == PPMD_PROPERTIES_BYTES => {
                let memory = u32::from_le_bytes(memory.try_into().ok()?);
                let order_held = (PPMD_SMALLEST_ORDER..=PPMD_LARGEST_ORDER).contains(order);
                let memory_held = (PPMD_SMALLEST_MEMORY..=PPMD_LARGEST_MEMORY).contains(&memory)
                    && ppmd_model_allocation(memory) <= LARGEST_ALLOCATION;
                (order_held && memory_held).then_some(MainCoder::Ppmd {
                    order: *order,
                    memory,
                })
            }
            _ => None,
        },
    }
}

fn ppmd_model_allocation(memory: u32) -> u64 {
    let memory = u64::from(memory);
    memory
        .saturating_add(PPMD_MODEL_ALIGNMENT.saturating_sub(memory & PPMD_MODEL_ALIGNMENT_MASK))
        .saturating_add(PPMD_MODEL_UNIT_BYTES)
}
