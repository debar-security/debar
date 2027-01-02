use crate::encoded_scripts::block_of_a_text::Block;
use crate::encoded_scripts::script_of_a_block::ScriptRead;
use crate::encoded_scripts::splitting_rule::{EVERY_RULE, SplittingRule};
use crate::encoded_scripts::walk_of_a_block::walk_of;
use crate::encoded_text::{Characters, EncodedDataInAText};
use crate::module::ModuleError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WholeReading {
    pub rule: SplittingRule,
    pub ends_at: u64,
}

pub fn whole_readings_of(
    block: Block,
    each_byte_alone: ScriptRead,
    text: &mut EncodedDataInAText<'_>,
) -> Result<Vec<WholeReading>, ModuleError> {
    if !each_byte_alone.held_a_high_byte || block.characters() != Characters::OneByte {
        let whole = WholeReading {
            rule: SplittingRule::EachByteAlone,
            ends_at: each_byte_alone.ends_at,
        };
        return Ok(each_byte_alone
            .is_whole
            .then_some(whole)
            .into_iter()
            .collect());
    }
    let mut whole = Vec::with_capacity(EVERY_RULE.len());
    let mut left = EVERY_RULE.to_vec();
    while let Some((rule, others)) = left.split_first() {
        let rule = *rule;
        let walk = walk_of(block, text, rule, others)?;
        whole.extend(
            walk.whole_up_to
                .map(|ends_at| WholeReading { rule, ends_at }),
        );
        left = walk.rules_that_differ;
    }
    Ok(whole)
}
