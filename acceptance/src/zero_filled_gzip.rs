#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff];
const BYTES_ONE_MATCH_REPEATS: u64 = 258;
const ZEROS_PER_CHECKSUM_UPDATE: usize = 1 << 20;

struct DeflateBits {
    bytes: Vec<u8>,
    pending: u64,
    pending_bits: u32,
}

impl DeflateBits {
    fn push_least_significant_first(&mut self, value: u64, bits: u32) {
        self.pending |= value << self.pending_bits;
        self.pending_bits += bits;
        while self.pending_bits >= 8 {
            self.bytes
                .push(u8::try_from(self.pending & 0xff).unwrap_or(0));
            self.pending >>= 8;
            self.pending_bits -= 8;
        }
    }

    fn push_huffman_code(&mut self, code: u64, bits: u32) {
        for position in (0..bits).rev() {
            self.push_least_significant_first((code >> position) & 1, 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.pending_bits > 0 {
            self.bytes
                .push(u8::try_from(self.pending & 0xff).unwrap_or(0));
        }
        self.bytes
    }
}

#[must_use]
pub fn gzip_of_zeros_decoding_to_at_least(decoded_bytes: u64) -> Vec<u8> {
    let repeats = decoded_bytes.div_ceil(BYTES_ONE_MATCH_REPEATS);
    let mut deflate = DeflateBits {
        bytes: Vec::new(),
        pending: 0,
        pending_bits: 0,
    };
    deflate.push_least_significant_first(0b011, 3);
    deflate.push_huffman_code(0b0011_0000, 8);
    for _ in 0..repeats {
        deflate.push_huffman_code(0b1100_0101, 8);
        deflate.push_huffman_code(0, 5);
    }
    deflate.push_huffman_code(0, 7);
    let decoded = 1 + repeats * BYTES_ONE_MATCH_REPEATS;

    let mut checksum = flate2::Crc::new();
    let zeros = vec![0u8; ZEROS_PER_CHECKSUM_UPDATE];
    let mut left = decoded;
    while left > 0 {
        let step = usize::try_from(left).map_or(ZEROS_PER_CHECKSUM_UPDATE, |left| {
            left.min(ZEROS_PER_CHECKSUM_UPDATE)
        });
        checksum.update(&zeros[..step]);
        left -= u64::try_from(step).unwrap_or(0);
    }

    let mut gzip = GZIP_HEADER.to_vec();
    gzip.extend_from_slice(&deflate.finish());
    gzip.extend_from_slice(&checksum.sum().to_le_bytes());
    gzip.extend_from_slice(
        &u32::try_from(decoded % (1 << 32))
            .unwrap_or(0)
            .to_le_bytes(),
    );
    gzip
}
