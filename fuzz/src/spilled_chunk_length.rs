use debar_platform::spill::CHUNK_BYTES;

#[must_use]
pub fn spilled_chunk_length(length_bytes: [u8; 3]) -> Option<usize> {
    let [high, middle, low] = length_bytes;
    usize::try_from(u32::from_be_bytes([0, high, middle, low]))
        .ok()
        .and_then(|length| length.checked_rem(CHUNK_BYTES))
        .and_then(|length| length.checked_add(1))
}

#[cfg(test)]
mod tests {
    use super::spilled_chunk_length;

    #[test]
    fn the_length_bytes_reach_every_chunk_length_from_one_byte_to_a_whole_chunk() {
        for (length_bytes, length) in [
            ([0x00, 0x00, 0x00], 1),
            ([0x00, 0xFF, 0xFF], 65_536),
            ([0x01, 0x00, 0x00], 65_537),
            ([0x01, 0xFF, 0xFF], 131_072),
            ([0x02, 0x00, 0x00], 1),
            ([0xFF, 0xFF, 0xFF], 131_072),
        ] {
            assert_eq!(
                spilled_chunk_length(length_bytes),
                Some(length),
                "{length_bytes:02x?}"
            );
        }
    }
}
