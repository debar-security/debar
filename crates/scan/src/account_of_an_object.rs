use std::ops::Range;

use debar_formats::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, DecodingEnd, Holds, JudgedWhole,
    Object, ObjectWindow, PartBytes, RawSectors, ReadBy, ReadFrom, StatesBytesInUse,
};
use debar_platform::input::{InputError, ObjectBytes};

use crate::not_scanned::{
    ACCOUNT_NOT_CHECKED, BYTES_IN_USE, CONTENT_NOT_HANDED_ON, LeftUnscanned, PART_NOT_READ_WHOLE,
};

pub(crate) const ROOM_FOR_THE_ACCOUNTS: u64 = 1024 * 1024;
const GAP_BYTES_READ_AT_ONCE: u64 = 4096;
const UNITS_FOR_A_GAP_READ: u64 = 64;
const SECTOR_DATA_READ_AT_ONCE: usize = 2048;
const SMALLEST_SECTOR_BYTES: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ItsPartsLie {
    InSectors,
    AsTheyMay,
}

pub(crate) struct AccountOfAnObject {
    pub(crate) accounts: Accounts,
    its_parts_are_checked: bool,
    pub(crate) its_parts_lie: ItsPartsLie,
    a_part_was_not_read_whole: bool,
    a_part_did_not_say_where_it_was_read: bool,
}

pub(crate) struct PartInTheAccount {
    from: Option<ReadFrom>,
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
            from: bytes.where_they_were_read(),
            ended,
        }
    }

    pub(crate) fn lies_in(&self) -> &[ObjectWindow] {
        match &self.from {
            Some(ReadFrom::TheObject(lies)) => lies.in_the_order_read(),
            _ => &[],
        }
    }
}

impl AccountOfAnObject {
    pub(crate) const fn kept_in(accounts: Accounts, module: &AccountsForItself<'_>) -> Self {
        Self {
            accounts,
            its_parts_are_checked: match module {
                AccountsForItself::NotYet { .. } => false,
                AccountsForItself::ByItsParts
                | AccountsForItself::ByItsPartsAndAllThatLiesBesideThem
                | AccountsForItself::ByItsPartsAndItsBytesInUse(_) => true,
            },
            its_parts_lie: match module {
                AccountsForItself::ByItsPartsAndItsBytesInUse(_) => ItsPartsLie::InSectors,
                AccountsForItself::NotYet { .. }
                | AccountsForItself::ByItsParts
                | AccountsForItself::ByItsPartsAndAllThatLiesBesideThem => ItsPartsLie::AsTheyMay,
            },
            a_part_was_not_read_whole: false,
            a_part_did_not_say_where_it_was_read: false,
        }
    }

    pub(crate) fn where_a_part_begins(&self, part: &PartInTheAccount) -> Option<(u64, ReadBy)> {
        match &part.from {
            Some(ReadFrom::TheObject(lies)) if self.its_parts_lie == ItsPartsLie::InSectors => {
                let first = lies.in_the_order_read().first()?;
                Some((first.offset, lies.read_by()))
            }
            _ => None,
        }
    }

    pub(crate) fn add(&mut self, part: PartInTheAccount, its_own_windows: &[ObjectWindow]) {
        if part.ended == DecodingEnd::BeforeIt {
            self.accounts.a_decoding_ended_early();
        }
        if self.its_parts_are_checked {
            self.note_where_it_was_read(part.from, its_own_windows);
        }
    }

    fn note_where_it_was_read(&mut self, from: Option<ReadFrom>, its_own_windows: &[ObjectWindow]) {
        match from {
            Some(ReadFrom::TheObject(lies)) => {
                self.a_part_was_not_read_whole |= lies.holds() == Holds::LessThanItDeclares;
                self.accounts.scanned(*lies);
            }
            Some(ReadFrom::ARun { run, window }) => run.was_scanned(window),
            Some(ReadFrom::BytesOtherPartsHold) => {}
            None => {
                self.a_part_did_not_say_where_it_was_read |= its_own_windows.is_empty();
                for window in its_own_windows {
                    self.accounts.scanned_window(*window);
                }
            }
        }
    }

    pub(crate) fn what_its_parts_scanned_around(&self, sought: &Range<u64>) -> Option<Range<u64>> {
        self.accounts
            .scanned_around(sought.start)
            .map(|window| window.offset..window.end())
            .filter(|scanned| sought.end <= scanned.end)
    }

    pub(crate) fn closed_with(
        &self,
        module: &AccountsForItself<'_>,
        object: &Object<'_>,
    ) -> Result<Option<LeftUnscanned>, InputError> {
        if self.accounts.content_is_owed_or_was_left_unsaid() {
            return Ok(Some(CONTENT_NOT_HANDED_ON));
        }
        if self.a_part_was_not_read_whole {
            return Ok(Some(PART_NOT_READ_WHOLE));
        }
        if self.accounts.a_run_was_not_checked() {
            return Ok(Some(ACCOUNT_NOT_CHECKED));
        }
        if self.a_part_did_not_say_where_it_was_read {
            return Ok(Some(CONTENT_NOT_HANDED_ON));
        }
        match module {
            AccountsForItself::NotYet { .. }
            | AccountsForItself::ByItsParts
            | AccountsForItself::ByItsPartsAndAllThatLiesBesideThem => Ok(None),
            AccountsForItself::ByItsPartsAndItsBytesInUse(states) => {
                self.bytes_in_use_left_out(*states, object)
            }
        }
    }

    fn bytes_in_use_left_out(
        &self,
        module: &dyn StatesBytesInUse,
        object: &Object<'_>,
    ) -> Result<Option<LeftUnscanned>, InputError> {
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
            (BytesInUse::Stated, Gap::Padding) => None,
            (BytesInUse::Stated, Gap::Content) if self.accounts.everything_scanned_was_kept() => {
                Some(BYTES_IN_USE)
            }
            (BytesInUse::NotLearnedForWantOfRoom, _) | (BytesInUse::Stated, Gap::Content) => {
                Some(ACCOUNT_NOT_CHECKED)
            }
        })
    }
}

pub(crate) fn left_beside_every_run(
    accounts: &Accounts,
    object: &Object<'_>,
) -> Result<Option<LeftUnscanned>, InputError> {
    let Some(JudgedWhole { from, end, sectors }) = accounts.judged_whole() else {
        return Ok(None);
    };
    let apart = accounts.read_apart(object);
    let end = end.min(apart.length());
    let judged = ObjectWindow {
        offset: from,
        length: end.saturating_sub(from),
    };
    let sectors = sectors.unwrap_or(RawSectors::OF_AN_IMAGE_OF_DATA_ALONE);
    let mut left = Ok(Gap::Padding);
    let looked = accounts.each_gap_in(judged, &mut |gap| {
        left = what_is_in_the_sectors_of(&apart, gap, sectors);
        match left {
            Ok(Gap::Padding) => AfterTheWindow::GoOn,
            Ok(Gap::Content) | Err(_) => AfterTheWindow::Stop,
        }
    });
    looked?;
    Ok(match left? {
        Gap::Padding if accounts.structures_left_content_across_two_layouts(&apart)? => {
            Some(BYTES_IN_USE)
        }
        Gap::Padding => None,
        Gap::Content if accounts.everything_scanned_was_kept() => Some(BYTES_IN_USE),
        Gap::Content => Some(ACCOUNT_NOT_CHECKED),
    })
}

fn what_is_in_the_sectors_of(
    object: &Object<'_>,
    gap: ObjectWindow,
    sectors: RawSectors,
) -> Result<Gap, InputError> {
    let mut piece = [0u8; SECTOR_DATA_READ_AT_ONCE];
    let mut at = gap.offset;
    while let Some(data) = sectors
        .data_at_or_after(at)
        .filter(|data| data.offset < gap.end())
    {
        let taken = data.end().min(gap.end()).saturating_sub(data.offset);
        let read = usize::try_from(taken)
            .ok()
            .and_then(|taken| piece.get_mut(..taken));
        let Some(read) = read else {
            return Ok(Gap::Content);
        };
        object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_GAP_READ)?;
        object.read_at(data.offset, read)?;
        let ends_a_sector_after = data.end().saturating_sub(data.offset) % SMALLEST_SECTOR_BYTES;
        if !each_sector_is_one_byte_repeated(read, ends_a_sector_after) {
            return Ok(Gap::Content);
        }
        at = data.end();
    }
    Ok(Gap::Padding)
}

fn each_sector_is_one_byte_repeated(bytes: &[u8], ends_a_sector_after: u64) -> bool {
    let whole = usize::try_from(SMALLEST_SECTOR_BYTES).unwrap_or(1).max(1);
    let first = usize::try_from(ends_a_sector_after)
        .unwrap_or(0)
        .min(bytes.len());
    let (before, sectors) = bytes.split_at(first);
    is_blank(before) && sectors.chunks(whole).all(is_blank)
}

fn is_blank(bytes: &[u8]) -> bool {
    bytes.is_empty() || is_one_byte_repeated(bytes)
}

fn is_one_byte_repeated(bytes: &[u8]) -> bool {
    bytes.get(1..) == bytes.len().checked_sub(1).and_then(|end| bytes.get(..end))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gap {
    Padding,
    Content,
}

pub(crate) fn what_is_in(object: &Object<'_>, gap: ObjectWindow) -> Result<Gap, InputError> {
    object
        .work()
        .charge_within_the_budget(UNITS_FOR_A_GAP_READ)?;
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
