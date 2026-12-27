use debar_platform::input::{InputError, ObjectBytes};
use memchr::memchr2_iter;

use crate::encoded_lines::lines::charge_work_on;
use crate::encoded_text::{EncodedDataInAText, EncodedText};
use crate::object::Object;

const BYTES_READ_TOGETHER: u64 = 16 * 1024;

pub fn announces_a_block_otherwise(content: &Object<'_>) -> Result<bool, InputError> {
    let mut text = EncodedDataInAText::new(content.clone()).in_a_shell_archive_too();
    let mut bytes = Vec::new();
    let mut from = 0;
    while from < content.length() {
        let length = content
            .length()
            .saturating_sub(from)
            .min(BYTES_READ_TOGETHER);
        bytes.resize(usize::try_from(length).unwrap_or(0), 0);
        content.read_at(from, &mut bytes)?;
        charge_work_on(content, bytes.len())?;
        for at in memchr2_iter(b'b', b'B', &bytes) {
            let may_go_on = bytes
                .get(at.saturating_add(1))
                .is_none_or(|next| b"eE\0".contains(next));
            if !may_go_on {
                continue;
            }
            let place = from.saturating_add(u64::try_from(at).unwrap_or(u64::MAX));
            for starts_at in [Some(place), place.checked_sub(1)].into_iter().flatten() {
                if text.starts_at(EncodedText::UuencodedAnnouncedOtherwise, starts_at)? {
                    return Ok(true);
                }
            }
        }
        from = from.saturating_add(length);
    }
    Ok(false)
}
