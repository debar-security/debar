use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::BoundedMemory;
use crate::object::Object;

const END_MARK: &[u8] = b"%%EOF";
const SEARCHED_AT_ONCE: u64 = 16 * 1024;
const LINE_ENDS: [u8; 2] = [b'\r', b'\n'];

pub fn end_of_a_document(document: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    let mut end = document.length();
    let mut piece = Vec::new();
    loop {
        let start = end.saturating_sub(SEARCHED_AT_ONCE);
        let length = end.saturating_sub(start);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        document
            .work()
            .charge_bytes_within_the_budget(ByteWork::Searched, length)?;
        document.read_at(start, &mut piece)?;
        if let Some(found) = memchr::memmem::rfind(&piece, END_MARK) {
            let behind = found.saturating_add(END_MARK.len());
            let line_ends = piece
                .get(behind..)
                .unwrap_or_default()
                .iter()
                .take_while(|byte| LINE_ENDS.contains(byte))
                .count();
            let into_the_piece = behind.saturating_add(line_ends);
            return Ok(vec![start.saturating_add(
                u64::try_from(into_the_piece).unwrap_or(u64::MAX),
            )]);
        }
        if start == 0 {
            return Ok(Vec::new());
        }
        end = start.saturating_add(END_MARK.length()).saturating_sub(1);
    }
}
