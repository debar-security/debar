use std::sync::LazyLock;

const POLYNOMIAL: u16 = 0xa001;

static REMAINDERS: LazyLock<[u16; 256]> = LazyLock::new(|| {
    let mut remainders = [0; 256];
    for (byte, remainder) in (0u16..).zip(&mut remainders) {
        *remainder = (0..u8::BITS).fold(byte, |left, _| {
            if left & 1 == 1 {
                (left >> 1) ^ POLYNOMIAL
            } else {
                left >> 1
            }
        });
    }
    remainders
});

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Crc16(u16);

impl Crc16 {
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
    use super::Crc16;

    #[test]
    fn the_check_of_the_nine_digits_is_the_published_one() {
        let mut crc = Crc16::default();
        crc.update(b"1234");
        crc.update(b"56789");
        assert_eq!(crc.value(), 0xbb3d);
    }
}
