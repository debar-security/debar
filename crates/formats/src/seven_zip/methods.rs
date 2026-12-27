pub const COPY: u64 = 0x00;
pub const DELTA: u64 = 0x03;
pub const X86_BRANCHES_BY_ITS_SHORT_ID: u64 = 0x04;
pub const POWERPC_BRANCHES_BY_THEIR_SHORT_ID: u64 = 0x05;
pub const IA64_BRANCHES_BY_THEIR_SHORT_ID: u64 = 0x06;
pub const ARM_BRANCHES_BY_THEIR_SHORT_ID: u64 = 0x07;
pub const ARM_THUMB_BRANCHES_BY_THEIR_SHORT_ID: u64 = 0x08;
pub const SPARC_BRANCHES_BY_THEIR_SHORT_ID: u64 = 0x09;
pub const ARM64_BRANCHES: u64 = 0x0a;
pub const RISCV_BRANCHES: u64 = 0x0b;
pub const LZMA2: u64 = 0x21;
pub const SWAPPED_PAIRS: u64 = 0x02_03_02;
pub const SWAPPED_FOURS: u64 = 0x02_03_04;
pub const LZMA: u64 = 0x03_01_01;
pub const PPMD: u64 = 0x03_04_01;
pub const DEFLATE: u64 = 0x04_01_08;
pub const DEFLATE64: u64 = 0x04_01_09;
pub const BZIP2: u64 = 0x04_02_02;
pub const X86_BRANCHES: u64 = 0x03_03_01_03;
pub const X86_BRANCHES_IN_FOUR_STREAMS: u64 = 0x03_03_01_1b;
pub const POWERPC_BRANCHES: u64 = 0x03_03_02_05;
pub const IA64_BRANCHES: u64 = 0x03_03_04_01;
pub const ARM_BRANCHES: u64 = 0x03_03_05_01;
pub const ARM_THUMB_BRANCHES: u64 = 0x03_03_07_01;
pub const SPARC_BRANCHES: u64 = 0x03_03_08_05;
pub const AES: u64 = 0x06_f1_07_01;

pub const LZMA_PROPERTIES_BYTES: usize = 5;
pub const PPMD_PROPERTIES_BYTES: usize = 5;
const BRANCHES_START_BYTES: usize = 4;
const AES_SALT_AND_VECTOR_BYTES: usize = 32;
const AES_PROPERTIES_BYTES: usize = 2 + AES_SALT_AND_VECTOR_BYTES;
const AES_BLOCK_BYTES: u64 = 16;
const RANGE_CODER_BYTES: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Method {
    id: u64,
    pub properties_bytes: usize,
    packs_nothing_into: PackedNothing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackedNothing {
    Bytes(u64),
    WhatItUnpacksTo,
    WhatItUnpacksToInWholeBlocks { of: u64 },
    FourStreams,
}

const FOUR_STREAMS_OF_NOTHING: [u64; 4] = [0, 0, 0, RANGE_CODER_BYTES];

impl Method {
    pub fn packs_nothing_into(&self, streams: u32, unpacks_to: u64) -> Option<Vec<u64>> {
        match (self.packs_nothing_into, streams) {
            (PackedNothing::Bytes(bytes), 1) => (unpacks_to == 0).then(|| vec![bytes]),
            (PackedNothing::WhatItUnpacksTo, 1) => Some(vec![unpacks_to]),
            (PackedNothing::WhatItUnpacksToInWholeBlocks { of }, 1) => {
                Some(vec![unpacks_to.checked_next_multiple_of(of)?])
            }
            (PackedNothing::FourStreams, 4) => {
                (unpacks_to == 0).then(|| FOUR_STREAMS_OF_NOTHING.to_vec())
            }
            _ => None,
        }
    }
}

const fn method(id: u64, properties_bytes: usize, packs_nothing_into: PackedNothing) -> Method {
    Method {
        id,
        properties_bytes,
        packs_nothing_into,
    }
}

const fn branches(id: u64) -> Method {
    method(id, BRANCHES_START_BYTES, PackedNothing::WhatItUnpacksTo)
}

const METHODS: [Method; 26] = [
    method(COPY, 0, PackedNothing::WhatItUnpacksTo),
    method(DELTA, 1, PackedNothing::WhatItUnpacksTo),
    method(SWAPPED_PAIRS, 0, PackedNothing::WhatItUnpacksTo),
    method(SWAPPED_FOURS, 0, PackedNothing::WhatItUnpacksTo),
    branches(X86_BRANCHES),
    branches(X86_BRANCHES_BY_ITS_SHORT_ID),
    branches(POWERPC_BRANCHES),
    branches(POWERPC_BRANCHES_BY_THEIR_SHORT_ID),
    branches(IA64_BRANCHES),
    branches(IA64_BRANCHES_BY_THEIR_SHORT_ID),
    branches(ARM_BRANCHES),
    branches(ARM_BRANCHES_BY_THEIR_SHORT_ID),
    branches(ARM_THUMB_BRANCHES),
    branches(ARM_THUMB_BRANCHES_BY_THEIR_SHORT_ID),
    branches(SPARC_BRANCHES),
    branches(SPARC_BRANCHES_BY_THEIR_SHORT_ID),
    branches(ARM64_BRANCHES),
    branches(RISCV_BRANCHES),
    method(X86_BRANCHES_IN_FOUR_STREAMS, 0, PackedNothing::FourStreams),
    method(LZMA, LZMA_PROPERTIES_BYTES, PackedNothing::Bytes(10)),
    method(LZMA2, 1, PackedNothing::Bytes(1)),
    method(
        PPMD,
        PPMD_PROPERTIES_BYTES,
        PackedNothing::Bytes(RANGE_CODER_BYTES),
    ),
    method(DEFLATE, 0, PackedNothing::Bytes(5)),
    method(DEFLATE64, 0, PackedNothing::Bytes(5)),
    method(BZIP2, 0, PackedNothing::Bytes(14)),
    method(
        AES,
        AES_PROPERTIES_BYTES,
        PackedNothing::WhatItUnpacksToInWholeBlocks {
            of: AES_BLOCK_BYTES,
        },
    ),
];

pub fn method_of(id: u64) -> Option<&'static Method> {
    METHODS.iter().find(|method| method.id == id)
}
