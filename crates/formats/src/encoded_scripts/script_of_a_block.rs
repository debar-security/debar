use crate::byte_store::Production;
use crate::encoded_scripts::alphabet::{ESCAPE, PlaceInTheAlphabet};
use crate::encoded_scripts::block_of_a_text::Block;
use crate::encoded_scripts::characters_of_a_block::{Character, CharactersOfABlock};
use crate::encoded_scripts::decoded_text::DecodedText;
use crate::encoded_scripts::mark::MARK_STARTS;
use crate::encoded_scripts::splitting_rule::SplittingRule;
use crate::encoded_text::{Characters, EncodedDataInAText};
use crate::module::ModuleError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptRead {
    pub ends_at: u64,
    pub is_whole: bool,
    pub held_a_high_byte: bool,
    pub is_plain: bool,
}

impl ScriptRead {
    pub const fn is_whole_and_plain(self) -> bool {
        self.is_whole && self.is_plain
    }
}

pub fn script_of(
    block: Block,
    text: &mut EncodedDataInAText<'_>,
    rule: SplittingRule,
    into: Option<&mut dyn Production>,
) -> Result<ScriptRead, ModuleError> {
    let mut characters = CharactersOfABlock::from(block, text, rule);
    let mut into = DecodedText::written_to(into);
    let mut place = PlaceInTheAlphabet::default();
    let mut counted = 0u64;
    let mut held_a_high_byte = false;
    let mut is_damaged = false;
    let mut is_plain = true;
    let mut ended = None;
    while let Some(unit) = characters.unit()? {
        if counted >= block.length() && !is_a_line_end(unit) {
            ended = characters.the_block_ends_here()?;
            if ended.is_some() {
                break;
            }
        }
        if unit == u16::from(MARK_STARTS) && characters.another_block_starts_at(characters.at())? {
            break;
        }
        let character = characters.next(unit)?;
        is_plain &= character.is_plain();
        match character {
            Character::LineEnd => {}
            Character::Written(written) => {
                into.put(u16::from(place.read(written)), block.characters())?;
            }
            Character::Escape(escaped) => {
                place.pass();
                into.put(u16::from(escaped.unwrap_or(ESCAPE)), block.characters())?;
            }
            Character::Wide(unit) => into.put(unit, block.characters())?,
            Character::High(character) => {
                held_a_high_byte = true;
                for byte in character.bytes() {
                    into.put(u16::from(*byte), Characters::OneByte)?;
                }
            }
        }
        if !character.is_one_the_encoder_writes() {
            is_damaged = true;
            if counted.saturating_add(character.counted()) >= block.length() {
                break;
            }
        }
        counted = counted.saturating_add(character.counted());
    }
    characters.charge()?;
    into.finish()?;
    Ok(ScriptRead {
        ends_at: ended.unwrap_or(characters.at()),
        is_whole: ended.is_some() && counted == block.length() && !is_damaged,
        held_a_high_byte,
        is_plain,
    })
}

fn is_a_line_end(unit: u16) -> bool {
    unit == u16::from(b'\r') || unit == u16::from(b'\n')
}
