use debar_matching::UnpackingStep;

use crate::packed_executables::working_image::WorkingImage;

const WORD_BITS: u32 = 32;
const WORD_BYTES: usize = 4;

pub struct StreamBits<'s> {
    input: &'s [u8],
    next: usize,
    word: u32,
    left: u32,
    fields_uncharged: u64,
}

impl<'s> StreamBits<'s> {
    pub fn new(input: &'s [u8]) -> Option<Self> {
        let mut bits = Self {
            input,
            next: 0,
            word: 0,
            left: 0,
            fields_uncharged: 0,
        };
        bits.word = bits.next_word()?;
        bits.left = WORD_BITS;
        Some(bits)
    }

    pub fn bit(&mut self) -> Option<u32> {
        self.bits(1)
    }

    pub fn bits(&mut self, count: u32) -> Option<u32> {
        self.fields_uncharged = self.fields_uncharged.saturating_add(1);
        let high = self.word.checked_shr(WORD_BITS.checked_sub(count)?)?;
        if count < self.left {
            self.word = self.word.checked_shl(count)?;
            self.left = self.left.checked_sub(count)?;
            return Some(high);
        }
        if count == self.left {
            self.word = self.next_word()?;
            self.left = WORD_BITS;
            return Some(high);
        }
        let needed = count.checked_sub(self.left)?;
        let word = self.next_word()?;
        let low = word.checked_shr(WORD_BITS.checked_sub(needed)?)?;
        self.word = word.checked_shl(needed)?;
        self.left = WORD_BITS.checked_sub(needed)?;
        Some(high | low)
    }

    pub fn charged_to(&mut self, image: &mut WorkingImage<'_, '_>) -> Option<()> {
        let fields = std::mem::take(&mut self.fields_uncharged);
        image.taken(UnpackingStep::BitFieldRead, fields)
    }

    pub fn literal(&mut self) -> Option<u8> {
        let byte = *self.input.get(self.next)?;
        self.next = self.next.checked_add(1)?;
        Some(byte)
    }

    fn next_word(&mut self) -> Option<u32> {
        let end = self.next.checked_add(WORD_BYTES)?;
        let bytes = self.input.get(self.next..end)?;
        self.next = end;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::StreamBits;
    use crate::object::Object;
    use crate::packed_executables::working_image::WorkingImage;

    const FIELDS_READ: u64 = 32_000;

    #[test]
    fn every_field_of_a_stream_read_is_charged() {
        let object = Object::held(Vec::new(), WorkMeter::unlimited());
        let mut image = WorkingImage::zeroed(0, &object);
        let input = vec![0x55; usize::try_from(FIELDS_READ / 8 + 4).unwrap()];
        let mut bits = StreamBits::new(&input).unwrap();
        for _ in 0..FIELDS_READ {
            bits.bit().unwrap();
        }
        bits.charged_to(&mut image).unwrap();
        image.settled().unwrap();
        let spent = object.work().spent();
        assert!(spent >= FIELDS_READ, "{spent} units");
    }

    #[test]
    fn words_are_read_most_significant_bit_first_with_literal_bytes_between() {
        let input = [0x00, 0x00, 0x00, 0xa0, 0x41, 0xff, 0xff, 0xff, 0xff];
        let mut bits = StreamBits::new(&input).unwrap();
        assert_eq!(bits.bits(3), Some(0b101));
        assert_eq!(bits.literal(), Some(0x41));
        assert_eq!(bits.bits(15), Some(0));
        assert_eq!(bits.bits(15), Some(1));
        assert_eq!(bits.bit(), Some(1));
    }

    #[test]
    fn the_next_word_is_fetched_as_soon_as_one_is_used_up() {
        let input = [0xff, 0xff, 0xff, 0xff];
        let mut bits = StreamBits::new(&input).unwrap();
        assert_eq!(bits.bits(15), Some(0x7fff));
        assert_eq!(bits.bits(15), Some(0x7fff));
        assert_eq!(bits.bits(2), None);
    }

    #[test]
    fn a_literal_past_the_input_is_refused() {
        let mut bits = StreamBits::new(&[0; 4]).unwrap();
        assert_eq!(bits.literal(), None);
    }
}
