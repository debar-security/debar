use crate::packed_executables::working_image::WorkingImage;

const FIRST_TAGS: u8 = 0x80;
const TAGS_LEFT: u8 = 0x7f;
const NEAR_DISTANCE_BITS: u32 = 4;
const FAR_DISTANCE: u32 = 0x7d00;
const MIDDLE_DISTANCE: u32 = 0x500;
const NEAREST_DISTANCES: u32 = 0x7f;

pub struct Decompressed {
    pub consumed: usize,
    pub produced: usize,
}

struct Stream<'i> {
    input: &'i [u8],
    at: usize,
    tags: u8,
}

impl Stream<'_> {
    fn tag_bit(&mut self, image: &mut WorkingImage<'_, '_>) -> Option<u32> {
        let held = self.tags;
        self.tags = held.wrapping_mul(2);
        if held & TAGS_LEFT != 0 {
            return Some(u32::from(held >> 7));
        }
        if self.at.checked_add(1)? >= self.input.len() {
            return None;
        }
        let loaded = *self.input.get(self.at)?;
        self.tags = loaded.wrapping_mul(2).wrapping_add(1);
        self.at = self.at.checked_add(1)?;
        image.charge(1)?;
        Some(u32::from(loaded >> 7))
    }

    fn data_byte(&mut self) -> Option<u8> {
        let byte = *self.input.get(self.at)?;
        self.at = self.at.checked_add(1)?;
        Some(byte)
    }

    fn gamma(&mut self, image: &mut WorkingImage<'_, '_>) -> Option<u32> {
        let mut value = 1u32;
        loop {
            value = value.wrapping_mul(2).wrapping_add(self.tag_bit(image)?);
            if self.tag_bit(image)? == 0 {
                return Some(value);
            }
        }
    }
}

struct Output {
    start: usize,
    room: usize,
    written: usize,
}

impl Output {
    fn byte(&mut self, image: &mut WorkingImage<'_, '_>, byte: u8) -> Option<()> {
        if self.written >= self.room {
            return None;
        }
        image.put(self.start.checked_add(self.written)?, byte)?;
        self.written = self.written.checked_add(1)?;
        Some(())
    }

    fn copied(
        &mut self,
        image: &mut WorkingImage<'_, '_>,
        distance: u32,
        length: u32,
    ) -> Option<()> {
        let distance = usize::try_from(distance).ok()?;
        let length = usize::try_from(length).ok()?;
        if length == 0 || length > self.room.checked_sub(self.written)? || distance > self.written {
            return None;
        }
        let to = self.start.checked_add(self.written)?;
        image.copy_forward(to.checked_sub(distance)?, to, length)?;
        self.written = self.written.checked_add(length)?;
        Some(())
    }
}

pub fn decompressed(
    input: &[u8],
    image: &mut WorkingImage<'_, '_>,
    start: usize,
    room: usize,
) -> Option<Decompressed> {
    let (&first, _) = input.split_first()?;
    let mut output = Output {
        start,
        room,
        written: 0,
    };
    output.byte(image, first)?;
    let mut stream = Stream {
        input,
        at: 1,
        tags: FIRST_TAGS,
    };
    let mut after_a_single_byte = 1u32;
    let mut last_distance = 0u32;
    loop {
        if stream.tag_bit(image)? == 0 {
            if output.written >= output.room {
                return None;
            }
            let byte = stream.data_byte()?;
            output.byte(image, byte)?;
            after_a_single_byte = 1;
            continue;
        }
        if stream.tag_bit(image)? == 0 {
            let selector = stream
                .gamma(image)?
                .wrapping_sub(1)
                .wrapping_sub(after_a_single_byte);
            after_a_single_byte = 0;
            if selector == 0 {
                let length = stream.gamma(image)?;
                output.copied(image, last_distance, length)?;
                continue;
            }
            let low = stream.data_byte()?;
            let distance = u32::from(low).wrapping_add(selector.wrapping_sub(1).wrapping_shl(8));
            let length = stream
                .gamma(image)?
                .wrapping_add(u32::from(distance >= FAR_DISTANCE))
                .wrapping_add(u32::from(distance >= MIDDLE_DISTANCE))
                .wrapping_add(u32::from(distance <= NEAREST_DISTANCES).wrapping_mul(2));
            last_distance = distance;
            output.copied(image, distance, length)?;
            continue;
        }
        if stream.tag_bit(image)? == 0 {
            let packed = stream.data_byte()?;
            let distance = u32::from(packed >> 1);
            if distance == 0 {
                return Some(Decompressed {
                    consumed: stream.at,
                    produced: output.written,
                });
            }
            last_distance = distance;
            after_a_single_byte = 0;
            output.copied(image, distance, u32::from(packed & 1).wrapping_add(2))?;
            continue;
        }
        let mut distance = 0u32;
        for _ in 0..NEAR_DISTANCE_BITS {
            distance = distance
                .wrapping_mul(2)
                .wrapping_add(stream.tag_bit(image)?);
        }
        after_a_single_byte = 1;
        if distance == 0 {
            output.byte(image, 0)?;
        } else {
            output.copied(image, distance, 1)?;
        }
    }
}
