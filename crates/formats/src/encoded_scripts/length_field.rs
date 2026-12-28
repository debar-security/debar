pub const LENGTH_CHARACTERS: usize = 6;
const NOT_BASE64: i64 = -1;

pub fn length_stated_in(field: &[u8]) -> u32 {
    let mut values = [NOT_BASE64; LENGTH_CHARACTERS];
    for (value, character) in values.iter_mut().zip(field) {
        *value = base64_value(*character).map_or(NOT_BASE64, i64::from);
    }
    let [first, second, third, fourth, fifth, sixth] = values;
    let bytes = [
        (first.max(0) << 2).wrapping_add(second >> 4),
        ((second & 0x0f) << 4).wrapping_add((third >> 2).max(0)),
        ((third & 0x03) << 6).wrapping_add(fourth.max(0)),
        (fifth.max(0) << 2).wrapping_add((sixth >> 4).max(0)),
    ];
    let length = bytes
        .iter()
        .rev()
        .fold(0i64, |length, byte| (length << 8).wrapping_add(*byte));
    let [first, second, third, fourth, ..] = length.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}

pub const fn base64_value(character: u8) -> Option<u8> {
    Some(match character {
        b'A'..=b'Z' => character.wrapping_sub(b'A'),
        b'a'..=b'z' => character.wrapping_sub(b'a').wrapping_add(26),
        b'0'..=b'9' => character.wrapping_sub(b'0').wrapping_add(52),
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}
