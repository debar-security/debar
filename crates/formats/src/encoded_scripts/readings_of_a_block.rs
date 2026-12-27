use crate::encoded_scripts::block_of_a_text::Block;
use crate::encoded_scripts::script_of_a_block::ScriptRead;
use crate::encoded_scripts::splitting_rule::{EVERY_RULE, SplittingRule};
use crate::encoded_scripts::walk_of_a_block::{Walk, walk_of};
use crate::encoded_text::{Characters, EncodedDataInAText};
use crate::module::ModuleError;

pub struct Readings {
    pub whole: Vec<WholeReading>,
    pub another_may_go_on: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WholeReading {
    pub rule: SplittingRule,
    pub ends_at: u64,
}

impl Readings {
    pub fn go_on_at(&self, each_byte_alone: ScriptRead) -> u64 {
        self.whole
            .iter()
            .map(|reading| reading.ends_at)
            .min()
            .unwrap_or(each_byte_alone.ends_at)
    }
}

pub fn readings_of(
    block: Block,
    each_byte_alone: ScriptRead,
    text: &mut EncodedDataInAText<'_>,
) -> Result<Readings, ModuleError> {
    if !each_byte_alone.held_a_high_byte || block.characters() != Characters::OneByte {
        let whole = WholeReading {
            rule: SplittingRule::EachByteAlone,
            ends_at: each_byte_alone.ends_at,
        };
        return Ok(Readings {
            whole: each_byte_alone
                .is_whole
                .then_some(whole)
                .into_iter()
                .collect(),
            another_may_go_on: false,
        });
    }
    let walks = walks_that_differ(block, text)?;
    let whole: Vec<WholeReading> = walks
        .iter()
        .filter_map(|(rule, walk)| {
            walk.whole_up_to().map(|ends_at| WholeReading {
                rule: *rule,
                ends_at,
            })
        })
        .collect();
    let another_may_go_on = match whole.iter().map(|reading| reading.ends_at).min() {
        Some(end) => {
            let end = block.end_at(text, end)?;
            walks
                .iter()
                .any(|(_, walk)| walk.whole_up_to().is_none() && walk.may_go_on_past(end))
        }
        None => false,
    };
    Ok(Readings {
        whole,
        another_may_go_on,
    })
}

fn walks_that_differ(
    block: Block,
    text: &mut EncodedDataInAText<'_>,
) -> Result<Vec<(SplittingRule, Walk)>, ModuleError> {
    let mut walks = Vec::with_capacity(EVERY_RULE.len());
    let mut left = EVERY_RULE.to_vec();
    while let Some((rule, others)) = left.split_first() {
        let rule = *rule;
        let (walk, others_that_differ) = walk_of(block, text, rule, others)?;
        walks.push((rule, walk));
        left = others_that_differ;
    }
    Ok(walks)
}
