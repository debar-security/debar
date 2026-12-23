use debar_formats::{
    Accounts, AfterTheWindow, BytesInUse, DecodingEnd, FormatModule, Holds, Object, ObjectWindow,
    PartBytes, WhereAPartLies,
};
use debar_platform::input::{InputError, ObjectBytes};

use crate::not_scanned::{
    ACCOUNT_NOT_CHECKED, BYTES_IN_USE, CONTENT_NOT_HANDED_ON, LeftUnscanned, PART_NOT_READ_WHOLE,
};

pub(crate) const ROOM_FOR_THE_ACCOUNTS: u64 = 1024 * 1024;
const GAP_BYTES_READ_AT_ONCE: u64 = 4096;

pub(crate) struct AccountOfAnObject {
    pub(crate) accounts: Accounts,
    a_decoding_ended_early: bool,
    a_part_was_not_read_whole: bool,
    a_part_did_not_say_where_it_lies: bool,
}

pub(crate) struct PartInTheAccount {
    lies: WhereAPartLies,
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
    pub(crate) const fn kept_in(accounts: Accounts) -> Self {
        Self {
            accounts,
            a_decoding_ended_early: false,
            a_part_was_not_read_whole: false,
            a_part_did_not_say_where_it_lies: false,
        }
    }

    pub(crate) fn add(&mut self, part: PartInTheAccount, its_own_windows: &[ObjectWindow]) {
        self.a_decoding_ended_early |= part.ended == DecodingEnd::BeforeIt;
        match part.lies {
            WhereAPartLies::NotSaid => self.a_part_did_not_say_where_it_lies = true,
            WhereAPartLies::InItsOwnWindows => {
                for window in its_own_windows {
                    self.accounts.scanned_window(*window);
                }
            }
            WhereAPartLies::InTheObject(lies) => {
                self.a_part_was_not_read_whole |= lies.holds() == Holds::LessThanItDeclares;
                self.accounts.scanned(*lies);
            }
            WhereAPartLies::InARun { run, window } => run.was_scanned(window),
            WhereAPartLies::InOtherParts => {}
        }
    }

    pub(crate) fn closed_with(
        &self,
        module: &dyn FormatModule,
        object: &Object<'_>,
    ) -> Result<Option<LeftUnscanned>, InputError> {
        if self.a_decoding_ended_early || self.accounts.content_was_left_unsaid() {
            return Ok(Some(CONTENT_NOT_HANDED_ON));
        }
        if self.a_part_was_not_read_whole {
            return Ok(Some(PART_NOT_READ_WHOLE));
        }
        if self.accounts.a_run_was_not_checked() {
            return Ok(Some(ACCOUNT_NOT_CHECKED));
        }
        let apart = self.accounts.read_apart(object);
        let mut left = Ok(Gap::Padding);
        let stated = module.bytes_in_use(&apart, &self.accounts, &mut |used| {
            let looked = self.accounts.each_gap_in(used, &mut |gap| {
                left = what_is_in(&apart, gap);
                match left {
                    Ok(Gap::Padding) => AfterTheWindow::GoOn,
                    Ok(Gap::Content) | Err(_) => AfterTheWindow::Stop,
                }
            });
            looked.unwrap_or_else(|error| {
                left = Err(error);
                AfterTheWindow::Stop
            })
        })?;
        Ok(match (stated, left?) {
            (BytesInUse::NotStatedByThisFormat, _) => None,
            (BytesInUse::Stated, Gap::Content) if self.accounts.everything_scanned_was_kept() => {
                Some(BYTES_IN_USE)
            }
            (BytesInUse::NotLearnedForWantOfRoom, _) | (BytesInUse::Stated, Gap::Content) => {
                Some(ACCOUNT_NOT_CHECKED)
            }
            (BytesInUse::Stated, Gap::Padding) => self
                .a_part_did_not_say_where_it_lies
                .then_some(CONTENT_NOT_HANDED_ON),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gap {
    Padding,
    Content,
}

fn what_is_in(object: &Object<'_>, gap: ObjectWindow) -> Result<Gap, InputError> {
    let mut at = gap.offset;
    let mut repeated = None;
    let mut piece = Vec::new();
    while at < gap.end() {
        let taken = gap.end().saturating_sub(at).min(GAP_BYTES_READ_AT_ONCE);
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
