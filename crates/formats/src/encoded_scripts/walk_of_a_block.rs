use crate::encoded_scripts::block_of_a_text::Block;
use crate::encoded_scripts::characters_of_a_block::{Character, CharactersOfABlock};
use crate::encoded_scripts::mark::MARK_STARTS;
use crate::encoded_scripts::splitting_rule::SplittingRule;
use crate::encoded_text::EncodedDataInAText;
use crate::module::ModuleError;

pub struct Walk {
    pub whole_up_to: Option<u64>,
    pub rules_that_differ: Vec<SplittingRule>,
}

pub fn walk_of(
    block: Block,
    text: &mut EncodedDataInAText<'_>,
    rule: SplittingRule,
    others: &[SplittingRule],
) -> Result<Walk, ModuleError> {
    let mut whole_up_to = None;
    let mut alike = others.to_vec();
    let mut rules_that_differ = Vec::new();
    let mut characters = CharactersOfABlock::from(block, text, rule);
    let mut counted = 0u64;
    while counted <= block.length()
        && let Some(unit) = characters.unit()?
    {
        let starts_at = characters.at();
        if counted == block.length() {
            whole_up_to = characters.the_block_ends_here()?;
            if whole_up_to.is_some() {
                break;
            }
        }
        if unit == u16::from(MARK_STARTS) && characters.another_block_starts_at(starts_at)? {
            break;
        }
        let character = characters.next(unit)?;
        if !character.is_one_the_encoder_writes() {
            break;
        }
        if let Character::High(high) = character {
            characters.also_read(u64::try_from(alike.len()).unwrap_or(u64::MAX))?;
            alike.retain(|other| {
                let is_alike = other.takes_alike(high.and_what_follows(), high.taken);
                if !is_alike {
                    rules_that_differ.push(*other);
                }
                is_alike
            });
            if let Some(index) = high.bytes().iter().rposition(|byte| *byte == MARK_STARTS)
                && characters.another_block_starts_at(block.characters().place(starts_at, index))?
            {
                break;
            }
        }
        counted = counted.saturating_add(character.counted());
    }
    characters.charge()?;
    Ok(Walk {
        whole_up_to,
        rules_that_differ,
    })
}
