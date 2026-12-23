use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::Accounts;
use crate::module::ObjectWindow;
use crate::object::Object;

const PIECE: u64 = 64 * 1024;

pub fn first_byte_not_zero(object: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
    let mut at = from;
    let mut piece = Vec::new();
    while at < object.length() {
        let taken = object.length().saturating_sub(at).min(PIECE);
        piece.resize(usize::try_from(taken).unwrap_or(0), 0);
        object
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, taken)?;
        object.read_at(at, &mut piece)?;
        if let Some(found) = piece.iter().position(|byte| *byte != 0) {
            return Ok(Some(
                at.saturating_add(u64::try_from(found).unwrap_or(u64::MAX)),
            ));
        }
        at = at.saturating_add(taken);
    }
    Ok(None)
}

pub fn what_follows_the_end(
    archive: &Object<'_>,
    end: u64,
    in_blocks_of: u64,
    accounts: &Accounts,
) -> Result<Option<ObjectWindow>, InputError> {
    if end == 0 {
        return Ok(None);
    }
    let found = match first_byte_not_zero(&accounts.read_apart(archive), end) {
        Err(InputError::WorkSpent) => None,
        found => found?,
    };
    Ok(found.map(|found| {
        let into_its_block = found
            .saturating_sub(end)
            .checked_rem(in_blocks_of)
            .unwrap_or(0);
        let offset = found.saturating_sub(into_its_block);
        ObjectWindow {
            offset,
            length: archive.length().saturating_sub(offset),
        }
    }))
}
