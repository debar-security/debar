use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::BoundedMemory;
use crate::object::Object;

const END_MARK: &[u8] = b"%%EOF";
const SEARCHED_AT_ONCE: u64 = 16 * 1024;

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
            return Ok(vec![
                start.saturating_add(u64::try_from(behind).unwrap_or(u64::MAX)),
            ]);
        }
        if start == 0 {
            return Ok(Vec::new());
        }
        end = start.saturating_add(END_MARK.length()).saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    fn end_of(document: &[u8]) -> Vec<u64> {
        let object = Object::held(document.to_vec(), WorkMeter::unlimited());
        end_of_a_document(&object, &BoundedMemory::bounded_by(Some(1 << 20))).unwrap()
    }

    #[test]
    fn a_document_ends_behind_its_last_mark_of_an_end_wherever_that_lies() {
        assert!(end_of(b"%PDF-1.4 no end").is_empty());
        assert!(end_of(b"%%EO").is_empty());
        assert_eq!(end_of(b"%PDF %%EOF more %%EOF tail"), [21]);
        let piece = usize::try_from(SEARCHED_AT_ONCE).unwrap();
        for behind in piece.saturating_sub(6)..piece.saturating_add(2) {
            let document = [&b"%PDF-1.4 %%EOF"[..], &vec![b' '; behind]].concat();
            assert_eq!(end_of(&document), [14], "{behind}");
        }
    }
}
