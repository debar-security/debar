pub type Blake2spDigest = [u8; DIGEST_BYTES];

const DIGEST_BYTES: usize = 32;
const LEAVES: usize = 8;
const BLOCK_BYTES: usize = 64;
const STRIPE_BYTES: usize = LEAVES * BLOCK_BYTES;
const BYTES_HELD_BACK: usize = 2 * STRIPE_BYTES;
const WORDS: usize = 8;
const FAN_OUT: u32 = 8;
const DEPTH: u32 = 2;
const INITIAL: [u32; WORDS] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
const MESSAGE_ORDER: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

type Lanes<const N: usize> = [u32; N];

#[derive(Clone, Copy)]
enum Position {
    Leaf(u32),
    Root,
}

#[derive(Clone, Copy)]
struct End {
    is_the_last_block: bool,
    of_the_last_node: bool,
}

const NOT_THE_LAST_BLOCK: End = End {
    is_the_last_block: false,
    of_the_last_node: false,
};

pub struct Blake2sp {
    leaves: [Lanes<LEAVES>; WORDS],
    hashed_of_each_leaf: u64,
    held_back: Vec<u8>,
}

impl Blake2sp {
    pub fn new() -> Self {
        let mut leaf = 0u32;
        let starts = [(); LEAVES].map(|()| {
            let start = initial_state(Position::Leaf(leaf));
            leaf = leaf.wrapping_add(1);
            start
        });
        let mut word = starts.map(IntoIterator::into_iter);
        Self {
            leaves: [(); WORDS].map(|()| {
                word.each_mut()
                    .map(|of_the_leaf| of_the_leaf.next().unwrap_or(0))
            }),
            hashed_of_each_leaf: 0,
            held_back: Vec::with_capacity(BYTES_HELD_BACK),
        }
    }

    pub fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let wanted = BYTES_HELD_BACK.saturating_sub(self.held_back.len());
            let (taken, rest) = bytes.split_at(wanted.min(bytes.len()));
            self.held_back.extend_from_slice(taken);
            bytes = rest;
            if self.held_back.len() == BYTES_HELD_BACK {
                self.hash_the_first_stripe_held();
            }
        }
    }

    pub fn digest(self) -> Blake2spDigest {
        let mut root = initial_state(Position::Root).map(|word| [word]);
        let digests: Vec<u8> = (0..LEAVES)
            .flat_map(|leaf| self.digest_of_a_leaf(leaf))
            .collect();
        hashed_to_the_end(&mut root, &digests, 0, true);
        bytes_of(&root)
    }

    fn hash_the_first_stripe_held(&mut self) {
        let (blocks, _) = self.held_back.as_chunks::<BLOCK_BYTES>();
        let Some(stripe) = blocks.first_chunk::<LEAVES>() else {
            return;
        };
        let words = stripe.map(|block| words_of(&block));
        let mut word_at = 0usize;
        let message = [(); 16].map(|()| {
            let word = words.map(|of_the_leaf| of_the_leaf.get(word_at).copied().unwrap_or(0));
            word_at = word_at.wrapping_add(1);
            word
        });
        self.hashed_of_each_leaf = self
            .hashed_of_each_leaf
            .wrapping_add(length_of(BLOCK_BYTES));
        compress(
            &mut self.leaves,
            &message,
            self.hashed_of_each_leaf,
            NOT_THE_LAST_BLOCK,
        );
        self.held_back.drain(..STRIPE_BYTES);
    }

    fn digest_of_a_leaf(&self, leaf: usize) -> Blake2spDigest {
        let mut state = self
            .leaves
            .map(|lanes| [lanes.get(leaf).copied().unwrap_or(0)]);
        let left: Vec<u8> = self
            .held_back
            .chunks(BLOCK_BYTES)
            .skip(leaf)
            .step_by(LEAVES)
            .flatten()
            .copied()
            .collect();
        let is_the_last_leaf = leaf == LEAVES.wrapping_sub(1);
        hashed_to_the_end(
            &mut state,
            &left,
            self.hashed_of_each_leaf,
            is_the_last_leaf,
        );
        bytes_of(&state)
    }
}

fn hashed_to_the_end(
    state: &mut [Lanes<1>; WORDS],
    bytes: &[u8],
    hashed_before: u64,
    of_the_last_node: bool,
) {
    let mut hashed = hashed_before;
    let mut rest = bytes;
    loop {
        let (taken, after) = rest.split_at(rest.len().min(BLOCK_BYTES));
        rest = after;
        let mut block = [0u8; BLOCK_BYTES];
        for (byte, present) in block.iter_mut().zip(taken) {
            *byte = *present;
        }
        hashed = hashed.wrapping_add(length_of(taken.len()));
        let is_the_last_block = rest.is_empty();
        compress(
            state,
            &words_of(&block).map(|word| [word]),
            hashed,
            End {
                is_the_last_block,
                of_the_last_node: is_the_last_block && of_the_last_node,
            },
        );
        if is_the_last_block {
            return;
        }
    }
}

fn initial_state(position: Position) -> [u32; WORDS] {
    let (node_offset, node_depth) = match position {
        Position::Leaf(leaf) => (leaf, 0),
        Position::Root => (0, 1),
    };
    let digest_bytes = u32::try_from(DIGEST_BYTES).unwrap_or(0);
    let parameters = [
        digest_bytes | FAN_OUT.wrapping_shl(16) | DEPTH.wrapping_shl(24),
        0,
        node_offset,
        u32::from_le_bytes([0, 0, node_depth, 32]),
        0,
        0,
        0,
        0,
    ];
    let mut parameters = parameters.into_iter();
    INITIAL.map(|word| word ^ parameters.next().unwrap_or(0))
}

fn words_of(block: &[u8; BLOCK_BYTES]) -> [u32; 16] {
    let (words, _) = block.as_chunks::<4>();
    let mut words = words.iter().map(|word| u32::from_le_bytes(*word));
    [(); 16].map(|()| words.next().unwrap_or(0))
}

fn bytes_of(state: &[Lanes<1>; WORDS]) -> Blake2spDigest {
    let mut bytes = state.iter().flatten().flat_map(|word| word.to_le_bytes());
    [(); DIGEST_BYTES].map(|()| bytes.next().unwrap_or(0))
}

fn length_of(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

fn low_and_high(count: u64) -> [u32; 2] {
    [count, count.wrapping_shr(u32::BITS)]
        .map(|part| u32::try_from(part & u64::from(u32::MAX)).unwrap_or(0))
}

fn compress<const N: usize>(
    state: &mut [Lanes<N>; WORDS],
    message: &[Lanes<N>; 16],
    hashed: u64,
    end: End,
) {
    let [hashed_low, hashed_high] = low_and_high(hashed);
    let flag = |set: bool| if set { u32::MAX } else { 0 };
    let [i0, i1, i2, i3, i4, i5, i6, i7] = INITIAL.map(|word| [word; N]);
    let mut upper = *state;
    let mut lower = [
        i0,
        i1,
        i2,
        i3,
        xor(i4, [hashed_low; N]),
        xor(i5, [hashed_high; N]),
        xor(i6, [flag(end.is_the_last_block); N]),
        xor(i7, [flag(end.of_the_last_node); N]),
    ];
    for order in &MESSAGE_ORDER {
        let m = order.map(|word| message.get(word).copied().unwrap_or([0; N]));
        round(&mut upper, &mut lower, &m);
    }
    for (word, (up, low)) in state.iter_mut().zip(upper.into_iter().zip(lower)) {
        *word = xor(*word, xor(up, low));
    }
}

fn round<const N: usize>(
    upper: &mut [Lanes<N>; WORDS],
    lower: &mut [Lanes<N>; WORDS],
    m: &[Lanes<N>; 16],
) {
    let [a0, a1, a2, a3, b0, b1, b2, b3] = upper;
    let [c0, c1, c2, c3, d0, d1, d2, d3] = lower;
    let [
        m0,
        m1,
        m2,
        m3,
        m4,
        m5,
        m6,
        m7,
        m8,
        m9,
        m10,
        m11,
        m12,
        m13,
        m14,
        m15,
    ] = m;
    mix([a0, b0, c0, d0], [m0, m1]);
    mix([a1, b1, c1, d1], [m2, m3]);
    mix([a2, b2, c2, d2], [m4, m5]);
    mix([a3, b3, c3, d3], [m6, m7]);
    mix([a0, b1, c2, d3], [m8, m9]);
    mix([a1, b2, c3, d0], [m10, m11]);
    mix([a2, b3, c0, d1], [m12, m13]);
    mix([a3, b0, c1, d2], [m14, m15]);
}

fn mix<const N: usize>([a, b, c, d]: [&mut Lanes<N>; 4], [first, second]: [&Lanes<N>; 2]) {
    *a = add(add(*a, *b), *first);
    *d = rotated(xor(*d, *a), 16);
    *c = add(*c, *d);
    *b = rotated(xor(*b, *c), 12);
    *a = add(add(*a, *b), *second);
    *d = rotated(xor(*d, *a), 8);
    *c = add(*c, *d);
    *b = rotated(xor(*b, *c), 7);
}

fn add<const N: usize>(mut left: Lanes<N>, right: Lanes<N>) -> Lanes<N> {
    for (left, right) in left.iter_mut().zip(right) {
        *left = left.wrapping_add(right);
    }
    left
}

fn xor<const N: usize>(mut left: Lanes<N>, right: Lanes<N>) -> Lanes<N> {
    for (left, right) in left.iter_mut().zip(right) {
        *left ^= right;
    }
    left
}

fn rotated<const N: usize>(words: Lanes<N>, by: u32) -> Lanes<N> {
    words.map(|word| word.rotate_right(by))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    const DIGESTS_OF_COUNTING_BYTES: [(usize, &str); 9] = [
        (
            0,
            "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f",
        ),
        (
            1,
            "a6b9eecc25227ad788c99d3f236debc8da408849e9a5178978727a81457f7239",
        ),
        (
            64,
            "52603b6cbfad4966cb044cb267568385cf35f21e6c45cf30aed19832cb51e9f5",
        ),
        (
            65,
            "fff24d3cc729d395daf978b0157306cb495797e6c8dca1731d2f6f81b849baae",
        ),
        (
            511,
            "50285271956932d39b0967202b56006cbb6d738ee29e5a867edf72c8c4386f1b",
        ),
        (
            512,
            "322ce06cc141a0b3d89bcdcfcb385975dbca56e5719a78c34000fcec2e15b55d",
        ),
        (
            513,
            "1336628c7f1541c7815fc0ff1fb5dfb07a85cf5a17a2872a3ce4b322d4a03d0b",
        ),
        (
            1_024,
            "c9f79171d19c3703b7ebf9f762ce3fd24b302e2281f72da31a65014ff923c859",
        ),
        (
            70_001,
            "c1c860db1051ab5af7e76dc7af70fdc8e60c7ddabbc46abd15f62d447e0ec12b",
        ),
    ];

    fn hexadecimal(digest: Blake2spDigest) -> String {
        digest.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    }

    #[test]
    fn counting_bytes_have_the_digests_of_the_published_implementation_in_whatever_pieces() {
        for (length, expected) in DIGESTS_OF_COUNTING_BYTES {
            let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(length).collect();
            for piece in [1, 63, 512, 1024, 5_000] {
                let mut hash = Blake2sp::new();
                for piece in bytes.chunks(piece) {
                    hash.update(piece);
                }
                assert_eq!(hexadecimal(hash.digest()), expected, "{length} by {piece}");
            }
        }
    }
}
