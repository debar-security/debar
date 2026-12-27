const LONGEST_WIDE_NAME: usize = 2_048;
const FEWEST_COPIED: usize = 2;

#[derive(Clone, Copy)]
enum Command {
    NarrowCharacter,
    CharacterOfThePage,
    WholeCharacter,
    CopyFromTheField,
}

impl Command {
    fn four_in(group: u8) -> [Self; 4] {
        [6u8, 4, 2, 0].map(|below| match (group >> below) & 0b11 {
            0 => Self::NarrowCharacter,
            1 => Self::CharacterOfThePage,
            2 => Self::WholeCharacter,
            _ => Self::CopyFromTheField,
        })
    }
}

enum Characters {
    One(u16),
    Copied { count: usize, shift: Option<u8> },
}

impl Characters {
    fn made_by(
        command: Command,
        page: u8,
        operands: &mut impl Iterator<Item = u8>,
    ) -> Option<Self> {
        let first = operands.next()?;
        Some(match command {
            Command::NarrowCharacter => Self::One(u16::from(first)),
            Command::CharacterOfThePage => Self::One(u16::from_le_bytes([first, page])),
            Command::WholeCharacter => Self::One(u16::from_le_bytes([first, operands.next()?])),
            Command::CopyFromTheField => Self::Copied {
                count: usize::from(first & 0x7f).saturating_add(FEWEST_COPIED),
                shift: if first & 0x80 == 0 {
                    None
                } else {
                    Some(operands.next()?)
                },
            },
        })
    }
}

pub fn unpacked_wide_name(field: &[u8], packed: &[u8]) -> Vec<u16> {
    let mut name = Vec::new();
    let mut packed = packed.iter().copied();
    let Some(page) = packed.next() else {
        return name;
    };
    while let Some(group) = packed.next() {
        for command in Command::four_in(group) {
            let Some(characters) = Characters::made_by(command, page, &mut packed) else {
                return name;
            };
            match characters {
                Characters::One(character) => name.push(character),
                Characters::Copied { count, shift } => {
                    let at_the_same_places = field.iter().skip(name.len()).take(count);
                    name.extend(at_the_same_places.map(|byte| match shift {
                        None => u16::from(*byte),
                        Some(shift) => u16::from_le_bytes([byte.wrapping_add(shift), page]),
                    }));
                }
            }
            if name.len() >= LONGEST_WIDE_NAME {
                name.truncate(LONGEST_WIDE_NAME);
                return name;
            }
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_command_makes_its_characters_from_its_operands() {
        let field = b"narrow name\0";
        let packed = [
            0x04,
            0b00_01_10_11,
            b'n',
            0x11,
            0x22,
            0x33,
            0x00,
            0b11_00_00_00,
            0x81,
            0x03,
        ];
        assert_eq!(
            unpacked_wide_name(field, &packed),
            [
                0x006e, 0x0411, 0x3322, 0x0072, 0x006f, 0x047a, 0x0423, 0x0471
            ]
        );
    }

    #[test]
    fn a_copy_stops_at_the_end_of_the_field_and_the_commands_after_it_go_on() {
        let packed = [0, 0b11_00_00_00, 0x7f, b'!'];
        assert_eq!(unpacked_wide_name(b"ab\0", &packed), [0x61, 0x62, 0, 0x21]);
    }

    #[test]
    fn a_name_ends_where_the_operands_of_a_command_are_missing() {
        for (packed, name) in [
            (&[0u8, 0b10_00_00_00, b'x'][..], &[][..]),
            (&[0, 0b00_10_00_00, b'x', b'y'], &[0x78]),
            (&[0, 0b11_00_00_00, 0x80], &[]),
            (&[0], &[]),
        ] {
            assert_eq!(unpacked_wide_name(b"field", packed), name, "{packed:?}");
        }
    }

    #[test]
    fn a_name_is_no_longer_than_2048_characters() {
        let field = vec![b'f'; 4_000];
        let mut packed = vec![0];
        packed.extend([0xff, 0x7f, 0x7f, 0x7f, 0x7f].repeat(8));
        assert_eq!(unpacked_wide_name(&field, &packed).len(), LONGEST_WIDE_NAME);
    }
}
