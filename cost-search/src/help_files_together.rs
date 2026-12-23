use acceptance::tar_archive::{Entry, tar_archive};

const LANGUAGE_AT: usize = 20;
const LANGUAGE_BYTES: usize = 4;
const LARGEST_TOGETHER: usize = 96 * 1024 * 1024;

#[must_use]
pub fn carried_together(mut files: Vec<Vec<u8>>) -> Vec<u8> {
    if files.len() < 2 {
        return files.pop().unwrap_or_default();
    }
    let mut room = LARGEST_TOGETHER;
    let mut entries = Vec::new();
    for (number, mut file) in (0u32..).zip(files) {
        let Some(left) = room.checked_sub(file.len()) else {
            break;
        };
        room = left;
        if let Some(language) = file
            .get_mut(LANGUAGE_AT..)
            .and_then(|onward| onward.get_mut(..LANGUAGE_BYTES))
        {
            language.copy_from_slice(&number.to_le_bytes());
        }
        entries.push(Entry::file(&format!("{number}.chm"), &file));
    }
    tar_archive(&entries)
}
