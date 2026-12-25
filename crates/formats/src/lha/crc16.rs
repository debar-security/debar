use std::sync::LazyLock;

const POLYNOMIAL: u16 = 0xa001;
const ONE: u16 = 0x8000;
const ONE_BLANK: u16 = 0x0080;
const BLANKS_THAT_CHANGE_NOTHING: u64 = 32_767;

static REMAINDERS: LazyLock<[u16; 256]> = LazyLock::new(|| {
    let mut remainders = [0; 256];
    for (byte, remainder) in (0u16..).zip(&mut remainders) {
        *remainder = (0..u8::BITS).fold(byte, |left, _| one_bit_on(left));
    }
    remainders
});

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Crc16(u16);

const fn one_bit_on(remainder: u16) -> u16 {
    if remainder & 1 == 1 {
        (remainder >> 1) ^ POLYNOMIAL
    } else {
        remainder >> 1
    }
}

fn product(left: u16, right: u16) -> u16 {
    let mut shifted = right;
    let mut product = 0;
    for bit in (0..u16::BITS).rev() {
        if left >> bit & 1 == 1 {
            product ^= shifted;
        }
        shifted = one_bit_on(shifted);
    }
    product
}

impl Crc16 {
    pub const fn nothing() -> Self {
        Self(0)
    }

    pub fn of(bytes: &[u8]) -> Self {
        let mut crc = Self::nothing();
        crc.update(bytes);
        crc
    }

    pub const fn without(self, part: Self) -> Self {
        Self(self.0 ^ part.0)
    }

    pub fn followed_by_blanks(self, blanks: u64) -> Self {
        let mut left = blanks % BLANKS_THAT_CHANGE_NOTHING;
        let mut by = ONE;
        let mut square = ONE_BLANK;
        while left > 0 {
            if left & 1 == 1 {
                by = product(by, square);
            }
            square = product(square, square);
            left >>= 1;
        }
        Self(product(self.0, by))
    }

    pub const fn value(self) -> u16 {
        self.0
    }

    pub fn update(&mut self, bytes: &[u8]) {
        let remainders = &*REMAINDERS;
        self.0 = bytes.iter().fold(self.0, |crc, byte| {
            let [low, high] = crc.to_le_bytes();
            remainders
                .get(usize::from(low ^ *byte))
                .map_or(0, |remainder| remainder ^ u16::from(high))
        });
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::Crc16;

    #[test]
    fn the_check_of_the_nine_digits_is_the_published_one() {
        let mut crc = Crc16::default();
        crc.update(b"1234");
        crc.update(b"56789");
        assert_eq!(crc.value(), 0xbb3d);
    }

    #[test]
    fn a_check_followed_by_blanks_is_the_check_of_the_bytes_and_the_blanks() {
        for blanks in [0usize, 1, 2, 7, 255, 32_766, 32_767, 32_768, 100_000] {
            let mut bytes = b"123456789".to_vec();
            let alone = Crc16::of(&bytes);
            bytes.resize(bytes.len() + blanks, 0);
            assert_eq!(
                alone.followed_by_blanks(u64::try_from(blanks).unwrap()),
                Crc16::of(&bytes),
                "{blanks} blanks"
            );
        }
    }
}
