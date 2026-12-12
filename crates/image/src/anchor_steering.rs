use std::collections::BTreeMap;

use crate::byte_rarity::{MatchedContent, rarity_of};
use crate::logical_group::MatchingPass;
use crate::pattern_group::{
    PendingPatternSignature, four_gram_hash, in_long_anchor_tables, long_filter_bits,
};
use crate::pattern_program::{Anchor, AnchorCase, LONG_ANCHOR_LENGTH};

const ROUNDS_OF_STEERING: usize = 3;
const LONG_TABLES: usize = 4;

type Window = [u8; LONG_ANCHOR_LENGTH];

pub(crate) fn steer_long_anchors_off_runs(
    signatures: &mut [PendingPatternSignature],
    content: MatchedContent,
    sharing_penalty: &dyn Fn(&[u8]) -> u32,
) {
    for _ in 0..ROUNDS_OF_STEERING {
        let slots = filter_widths(signatures).map(|width| RunSlots::at(width, content));
        let mut steered = false;
        for signature in signatures.iter_mut() {
            let (pass, placement) = (signature.pass, signature.placement);
            for (index, segment) in signature.segments.iter_mut().enumerate() {
                let Ok(index) = u32::try_from(index) else {
                    break;
                };
                let Anchor::Long { bytes, case, .. } = segment.anchor else {
                    continue;
                };
                if !in_long_anchor_tables(placement, index, segment) {
                    continue;
                }
                let Some(slots) = slots.get(long_table(pass, case)) else {
                    continue;
                };
                let crowding = |window: &[u8]| slots.crowding(window, case, content);
                if crowding(&bytes) == 0 {
                    continue;
                }
                segment.choose_anchor_again(content, &|window| {
                    sharing_penalty(window).saturating_add(crowding(window))
                });
                steered |=
                    !matches!(segment.anchor, Anchor::Long { bytes: now, .. } if now == bytes);
            }
        }
        if !steered {
            return;
        }
    }
}

struct RunSlots {
    width: u32,
    runs_by_slot: BTreeMap<u32, Vec<(Window, u32)>>,
}

impl RunSlots {
    fn at(width: u32, content: MatchedContent) -> Self {
        let mut runs_by_slot: BTreeMap<u32, Vec<(Window, u32)>> = BTreeMap::new();
        for byte in 0..=u8::MAX {
            let run = [byte; LONG_ANCHOR_LENGTH];
            runs_by_slot
                .entry(four_gram_hash(u32::from_le_bytes(run), width))
                .or_default()
                .push((run, rarity_of(&run, content)));
        }
        Self {
            width,
            runs_by_slot,
        }
    }

    fn crowding(&self, window: &[u8], case: AnchorCase, content: MatchedContent) -> u32 {
        let Ok(window) = Window::try_from(window) else {
            return 0;
        };
        let slot = four_gram_hash(u32::from_le_bytes(window), self.width);
        let Some(runs) = self.runs_by_slot.get(&slot) else {
            return 0;
        };
        let own_rarity = rarity_of(&window, content);
        runs.iter()
            .filter(|(run, _)| *run != window && reaches_the_table(*run, case))
            .map(|(_, run_rarity)| own_rarity.saturating_sub(*run_rarity))
            .max()
            .unwrap_or(0)
    }
}

fn reaches_the_table(run: Window, case: AnchorCase) -> bool {
    match case {
        AnchorCase::Exact => true,
        AnchorCase::Folded => !run.iter().any(u8::is_ascii_uppercase),
    }
}

fn filter_widths(signatures: &[PendingPatternSignature]) -> [u32; LONG_TABLES] {
    let mut anchors: [Vec<Window>; LONG_TABLES] = Default::default();
    for signature in signatures {
        for (index, segment) in signature.segments.iter().enumerate() {
            let Ok(index) = u32::try_from(index) else {
                break;
            };
            if let Anchor::Long { bytes, case, .. } = segment.anchor
                && in_long_anchor_tables(signature.placement, index, segment)
                && let Some(table) = anchors.get_mut(long_table(signature.pass, case))
            {
                table.push(bytes);
            }
        }
    }
    anchors.map(|mut table| {
        table.sort_unstable();
        table.dedup();
        long_filter_bits(table.len())
    })
}

const fn long_table(pass: MatchingPass, case: AnchorCase) -> usize {
    match (pass, case) {
        (MatchingPass::Main, AnchorCase::Exact) => 0,
        (MatchingPass::Main, AnchorCase::Folded) => 1,
        (MatchingPass::Second, AnchorCase::Exact) => 2,
        (MatchingPass::Second, AnchorCase::Folded) => 3,
    }
}
