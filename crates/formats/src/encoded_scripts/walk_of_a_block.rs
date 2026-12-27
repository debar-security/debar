use crate::encoded_scripts::block_of_a_text::{Block, EndOfAWholeBlock};
use crate::encoded_scripts::characters_of_a_block::{Character, CharactersOfABlock};
use crate::encoded_scripts::mark::MARK_STARTS;
use crate::encoded_scripts::splitting_rule::SplittingRule;
use crate::encoded_text::EncodedDataInAText;
use crate::module::ModuleError;

const AN_END_STARTS: u8 = b'=';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Walk {
    ended_as_stated_at: Option<u64>,
    is_damaged: bool,
    past_its_length_at: Option<u64>,
    last_end_passed: u64,
    a_character_swallowed_a_mark: bool,
}

impl Walk {
    pub fn whole_up_to(&self) -> Option<u64> {
        self.ended_as_stated_at.filter(|_| !self.is_damaged)
    }

    pub fn may_go_on_past(&self, end: EndOfAWholeBlock) -> bool {
        if self.ended_as_stated_at.is_some() {
            return true;
        }
        if self.past_its_length_at.is_some_and(|at| at <= end.ends_at) {
            return false;
        }
        end.an_escaped_character_follows
            || self.last_end_passed > end.ends_at
            || self.a_character_swallowed_a_mark
    }
}

pub fn walk_of(
    block: Block,
    text: &mut EncodedDataInAText<'_>,
    rule: SplittingRule,
    others: &[SplittingRule],
) -> Result<(Walk, Vec<SplittingRule>), ModuleError> {
    let mut walk = Walk {
        ended_as_stated_at: None,
        is_damaged: false,
        past_its_length_at: None,
        last_end_passed: 0,
        a_character_swallowed_a_mark: false,
    };
    let mut alike = others.to_vec();
    let mut differ = Vec::new();
    let mut characters = CharactersOfABlock::from(block, text, rule);
    let mut counted = 0u64;
    while let Some(unit) = characters.unit()? {
        let starts_at = characters.at();
        if counted == block.length()
            && let Some(ends_at) = characters.the_block_ends_here()?
        {
            walk.ended_as_stated_at = Some(ends_at);
            break;
        }
        if unit == u16::from(AN_END_STARTS)
            && let Some(ends_at) = characters.an_end_stands_here()?
        {
            walk.last_end_passed = ends_at;
            if counted > block.length() {
                break;
            }
        }
        if unit == u16::from(MARK_STARTS) && characters.another_block_starts_at(starts_at)? {
            break;
        }
        let character = characters.next(unit)?;
        if let Character::High(high) = character {
            characters.also_read(u64::try_from(alike.len()).unwrap_or(u64::MAX))?;
            alike.retain(|other| {
                let is_alike = other.takes_alike(high.and_what_follows(), high.taken);
                if !is_alike {
                    differ.push(*other);
                }
                is_alike
            });
        }
        let swallowed = match character {
            Character::High(high) => high.bytes().iter().rposition(|byte| *byte == MARK_STARTS),
            Character::Escape(Some(b'\r')) => Some(1),
            _ => None,
        };
        if let Some(index) = swallowed
            && characters.another_block_starts_at(block.characters().place(starts_at, index))?
        {
            walk.a_character_swallowed_a_mark = matches!(character, Character::High(_));
            break;
        }
        walk.is_damaged |= !character.is_one_the_encoder_writes();
        counted = counted.saturating_add(character.counted());
        if counted > block.length() && walk.past_its_length_at.is_none() {
            walk.past_its_length_at = Some(characters.at());
        }
    }
    characters.charge()?;
    Ok((walk, differ))
}
