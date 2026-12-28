use debar_platform::input::InputError;
use memchr::memmem;

use super::Suspect;
use crate::charged_instructions::charge_instructions;
use crate::little_endian::{Fields, read_within};

const BYTES_AT_THE_ENTRY_POINT: u64 = 4096;
const NAME_LIES_IN_THE_FIRST: usize = 4040;
const IMPORTED_NAME: &[u8] = b"GetProcAddress\0";
const HIDDEN_BY_THE_KEYS: [u32; 3] = [0x0050_5a4f, 0x000f_fffb, 0xb8];
const KEY_BYTES: usize = 4;
const PAIR_BYTES: usize = 8;

pub fn marks(suspect: &Suspect<'_, '_>) -> Result<bool, InputError> {
    if suspect.executable.entry_point != suspect.last.start {
        return Ok(false);
    }
    let Some(entered) = read_within(
        suspect.object,
        u64::from(suspect.last.start),
        BYTES_AT_THE_ENTRY_POINT,
    )?
    else {
        return Ok(false);
    };
    charge_instructions(&suspect.work, BYTES_AT_THE_ENTRY_POINT)?;
    let searched = entered.get(..NAME_LIES_IN_THE_FIRST).unwrap_or_default();
    let keys = memmem::find(searched, IMPORTED_NAME)
        .and_then(|at| at.checked_add(IMPORTED_NAME.len()))
        .and_then(|at| entered.get(at..))
        .unwrap_or_default();
    Ok(
        keys.len() >= PAIR_BYTES.saturating_mul(HIDDEN_BY_THE_KEYS.len())
            && keys
                .as_chunks::<PAIR_BYTES>()
                .0
                .iter()
                .zip(HIDDEN_BY_THE_KEYS)
                .all(|(pair, hidden)| {
                    let pair = Fields::of(pair);
                    pair.u32_at(0) ^ pair.u32_at(KEY_BYTES) == hidden
                }),
    )
}
