use debar_formats::narrowed_unit;

const BYTES_CONVERTED_TOGETHER: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkedEncoding {
    BigEndianPairs,
    LittleEndianPairs,
    BigEndianFours,
    LittleEndianFours,
}

struct NotACharacter {
    first_byte: u8,
}

impl MarkedEncoding {
    pub fn shown_by(first_bytes: &[u8]) -> Option<Self> {
        match first_bytes.first_chunk::<4>()? {
            [0, 0, 0xfe, 0xff]
            | [0, 0, 0, b'<']
            | [0, 0, 0xff, 0xfe]
            | [0, 0, b'<', 0]
            | [0, b'<', 0, 0]
            | [0xfe, 0xff, 0, 0] => Some(Self::BigEndianFours),
            [0xff, 0xfe, 0, 0] | [b'<', 0, 0, 0] => Some(Self::LittleEndianFours),
            [0xfe, 0xff, _, _] | [0, b'<', 0, b'?'] => Some(Self::BigEndianPairs),
            [0xff, 0xfe, _, _] | [b'<', 0, b'?', 0] => Some(Self::LittleEndianPairs),
            _ => None,
        }
    }

    pub fn narrowed(self, text: &[u8]) -> Vec<u8> {
        let (whole, rest) = text.as_chunks::<BYTES_CONVERTED_TOGETHER>();
        let mut narrowed = Vec::with_capacity(text.len());
        let converted = self.narrow(whole.as_flattened(), &mut narrowed);
        let converted = converted.and_then(|()| {
            if rest.is_empty() {
                return Ok(());
            }
            let mut last = [0u8; BYTES_CONVERTED_TOGETHER];
            for (filled, byte) in last.iter_mut().zip(rest) {
                *filled = *byte;
            }
            self.narrow(&last, &mut narrowed)
        });
        if let Err(NotACharacter { first_byte }) = converted {
            narrowed.push(first_byte);
        }
        narrowed.retain(|byte| *byte != 0);
        narrowed
    }

    fn narrow(self, whole: &[u8], narrowed: &mut Vec<u8>) -> Result<(), NotACharacter> {
        match self {
            Self::BigEndianPairs => narrow_utf16(whole, u16::from_be_bytes, narrowed),
            Self::LittleEndianPairs => narrow_utf16(whole, u16::from_le_bytes, narrowed),
            Self::BigEndianFours => narrow_utf32(whole, u32::from_be_bytes, narrowed),
            Self::LittleEndianFours => narrow_utf32(whole, u32::from_le_bytes, narrowed),
        }
    }
}

fn narrow_utf16(
    text: &[u8],
    unit_of: fn([u8; 2]) -> u16,
    narrowed: &mut Vec<u8>,
) -> Result<(), NotACharacter> {
    let (units, _) = text.as_chunks::<2>();
    let mut at = 0usize;
    for character in char::decode_utf16(units.iter().map(|unit| unit_of(*unit))) {
        let Ok(character) = character else {
            return Err(NotACharacter {
                first_byte: units.get(at).map_or(0, |[first, _]| *first),
            });
        };
        at = at.saturating_add(character.len_utf16());
        push_narrowed(character, narrowed);
    }
    Ok(())
}

fn narrow_utf32(
    text: &[u8],
    code_of: fn([u8; 4]) -> u32,
    narrowed: &mut Vec<u8>,
) -> Result<(), NotACharacter> {
    for unit in text.as_chunks::<4>().0 {
        let Some(character) = char::from_u32(code_of(*unit)) else {
            let [first_byte, ..] = *unit;
            return Err(NotACharacter { first_byte });
        };
        push_narrowed(character, narrowed);
    }
    Ok(())
}

fn push_narrowed(character: char, narrowed: &mut Vec<u8>) {
    narrowed.extend(
        character
            .encode_utf16(&mut [0; 2])
            .iter()
            .map(|unit| narrowed_unit(*unit)),
    );
}
