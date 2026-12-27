use std::rc::Rc;

use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::encoded_lines::encoded_blocks::starts_a_block;
use crate::encoded_lines::lines::{LineReader, Reading, charge_work_on};
use crate::object::Object;
use crate::uuencoded_files::one_byte_a_character::OneByteACharacter;

const WORK_OF_LOOKING_AT_A_LINE_IN_BYTES: usize = 16;

pub fn holds_the_start_of_an_encoded_block(
    text: &Object<'_>,
    typed: ObjectKind,
) -> Result<bool, InputError> {
    if a_line_starts_a_block(text)? {
        return Ok(true);
    }
    match OneByteACharacter::of_a_text_typed(text, typed)? {
        Some(narrow) => a_line_starts_a_block(&Object::kept(Rc::new(narrow), text.work())),
        None => Ok(false),
    }
}

fn a_line_starts_a_block(text: &Object<'_>) -> Result<bool, InputError> {
    let mut lines = LineReader::new(text, 0, text.length(), Reading::Again);
    while let Some(line) = lines.next_line()? {
        charge_work_on(
            text,
            WORK_OF_LOOKING_AT_A_LINE_IN_BYTES.saturating_add(line.text.len()),
        )?;
        if starts_a_block(&line.text) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn a_block_starts_with_its_line_in_characters_of_one_byte_or_two() {
        for (text, starts) in [
            ("words\nBEGIN 644 a\n", true),
            ("words\nbegin\t644 a\n", true),
            ("words\n=ybegin line=128 size=1 name=a\n", true),
            ("words\nbegin with this\nand end\n", false),
        ] {
            let holds = |bytes: Vec<u8>, typed| {
                let text = Object::held(bytes, WorkMeter::unlimited());
                holds_the_start_of_an_encoded_block(&text, typed).unwrap()
            };
            let wide = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert_eq!(holds(text.into(), ObjectKind::Text), starts, "{text}");
            assert_eq!(
                holds(wide, ObjectKind::TextUtf16LittleEndian),
                starts,
                "{text}"
            );
        }
    }
}
