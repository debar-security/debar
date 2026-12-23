use debar_formats::{
    Accounts, AfterTheWindow, BytesInUse, DecodingEnd, FormatModule, Holds, Object, ObjectWindow,
    PartBytes, WhereItLies, Windows,
};
use debar_platform::input::{InputError, ObjectBytes};

use crate::not_scanned::{
    ACCOUNT_NOT_CHECKED, BYTES_IN_USE, CONTENT_NOT_HANDED_ON, LeftUnscanned,
    PART_SHORTER_THAN_DECLARED,
};

pub(crate) const ROOM_FOR_THE_ACCOUNTS: u64 = 1024 * 1024;
const GAP_BYTES_READ_AT_ONCE: u64 = 4096;

pub(crate) struct AccountOfAnObject {
    pub(crate) accounts: Accounts,
    covered: Windows,
    a_decoding_ended_early: bool,
    a_part_held_less_than_declared: bool,
}

pub(crate) struct PartInTheAccount {
    lies: Option<WhereItLies>,
    ended: DecodingEnd,
}

impl PartInTheAccount {
    pub(crate) fn taken_from(bytes: &mut PartBytes<'_>) -> Self {
        let ended = match bytes {
            PartBytes::Decoded { ended, .. } => *ended,
            PartBytes::Window { .. }
            | PartBytes::Produced(_)
            | PartBytes::HeldElsewhere { .. }
            | PartBytes::Regenerable(_)
            | PartBytes::Kept(_)
            | PartBytes::KeptCopy { .. } => DecodingEnd::WhereTheFormatEndsIt,
        };
        Self {
            lies: bytes.where_they_lie(),
            ended,
        }
    }
}

impl AccountOfAnObject {
    pub(crate) fn kept_in(accounts: Accounts) -> Self {
        Self {
            covered: Windows::within(&accounts),
            accounts,
            a_decoding_ended_early: false,
            a_part_held_less_than_declared: false,
        }
    }

    pub(crate) fn add(&mut self, part: PartInTheAccount) {
        self.a_decoding_ended_early |= part.ended == DecodingEnd::BeforeIt;
        if let Some(lies) = part.lies {
            self.a_part_held_less_than_declared |= lies.holds() == Holds::LessThanItDeclares;
            lies.added_to(&mut self.covered);
        }
    }

    pub(crate) fn closed_with(
        &mut self,
        module: &dyn FormatModule,
        object: &Object<'_>,
    ) -> Result<Option<LeftUnscanned>, InputError> {
        if self.a_decoding_ended_early || self.accounts.content_was_left_unsaid() {
            return Ok(Some(CONTENT_NOT_HANDED_ON));
        }
        if self.a_part_held_less_than_declared {
            return Ok(Some(PART_SHORTER_THAN_DECLARED));
        }
        self.covered.put_in_order();
        let apart = self.accounts.read_apart(object);
        let mut left = Ok(Gap::Padding);
        let covered = &self.covered;
        let stated = module.bytes_in_use(&apart, &self.accounts, &mut |used| {
            covered.each_gap_in(used, &mut |gap| {
                left = what_is_in(&apart, gap);
                match left {
                    Ok(Gap::Padding) => AfterTheWindow::GoOn,
                    Ok(Gap::Content) | Err(_) => AfterTheWindow::Stop,
                }
            })
        })?;
        Ok(match (stated, left?) {
            (BytesInUse::NotStatedByThisFormat, _) | (BytesInUse::Stated, Gap::Padding) => None,
            (BytesInUse::Stated, Gap::Content) if covered.are_kept_whole() => Some(BYTES_IN_USE),
            (BytesInUse::NotLearnedForWantOfRoom, _) | (BytesInUse::Stated, Gap::Content) => {
                Some(ACCOUNT_NOT_CHECKED)
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gap {
    Padding,
    Content,
}

fn what_is_in(object: &Object<'_>, gap: ObjectWindow) -> Result<Gap, InputError> {
    let end = gap.offset.saturating_add(gap.length);
    let mut at = gap.offset;
    let mut repeated = None;
    let mut piece = Vec::new();
    while at < end {
        let taken = end.saturating_sub(at).min(GAP_BYTES_READ_AT_ONCE);
        piece.resize(usize::try_from(taken).unwrap_or(0), 0);
        object.read_at(at, &mut piece)?;
        let first = *repeated.get_or_insert(piece.first().copied().unwrap_or(0));
        if piece.iter().any(|byte| *byte != first) {
            return Ok(Gap::Content);
        }
        at = at.saturating_add(taken);
    }
    Ok(Gap::Padding)
}
