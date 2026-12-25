const FIRST_ORDER: [std::ops::RangeInclusive<u8>; 5] = [
    0x20..=0x7f,
    0x00..=0x1f,
    0xa0..=0xdf,
    0x80..=0x9f,
    0xe0..=0xff,
];

pub struct RecencyList {
    front: u8,
    after: [u8; 256],
    before: [u8; 256],
}

impl RecencyList {
    pub fn before_the_first_byte() -> Self {
        let mut list = Self {
            front: b' ',
            after: [0; 256],
            before: [0; 256],
        };
        let order = || FIRST_ORDER.into_iter().flatten();
        for (byte, next) in order().zip(order().skip(1).chain(std::iter::once(b' '))) {
            list.join(byte, next);
        }
        list
    }

    pub fn at(&self, place: usize) -> u8 {
        let mut byte = self.front;
        for _ in 0..place {
            byte = self.after_byte(byte);
        }
        byte
    }

    pub fn moved_to_the_front(&mut self, byte: u8) {
        if byte == self.front {
            return;
        }
        self.join(self.before_byte(byte), self.after_byte(byte));
        let last = self.before_byte(self.front);
        self.join(last, byte);
        self.join(byte, self.front);
        self.front = byte;
    }

    fn after_byte(&self, byte: u8) -> u8 {
        self.after.get(usize::from(byte)).copied().unwrap_or(0)
    }

    fn before_byte(&self, byte: u8) -> u8 {
        self.before.get(usize::from(byte)).copied().unwrap_or(0)
    }

    fn join(&mut self, byte: u8, next: u8) {
        if let Some(after) = self.after.get_mut(usize::from(byte)) {
            *after = next;
        }
        if let Some(before) = self.before.get_mut(usize::from(next)) {
            *before = byte;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RecencyList;

    #[test]
    fn a_byte_put_out_stands_first_and_the_others_keep_their_order() {
        let mut list = RecencyList::before_the_first_byte();
        assert_eq!(
            [0, 1, 95, 96, 255].map(|place| list.at(place)),
            [0x20, 0x21, 0x7f, 0x00, 0xff]
        );
        for byte in [0x41, 0xff, 0x41, 0x41, 0x20] {
            list.moved_to_the_front(byte);
        }
        assert_eq!(
            [0, 1, 2, 3, 4, 255].map(|place| list.at(place)),
            [0x20, 0x41, 0xff, 0x21, 0x22, 0xfe]
        );
    }
}
