#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[allow(dead_code)]
#[path = "builders/fsg_packed.rs"]
mod fsg_packed;

use acceptance::{
    comparison_report_objects, compile, peak_heap_bytes_to_scan, scratch_directory, write_file,
};
use fsg_packed::{Fsg131, parts};
use serde_json::json;

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const BODIES: &str = "Test.Unused:0:*:4e45564552464f554e44\n";
const SUPPORT_AT: usize = 0x200;
const SECTION_TABLE_AT: usize = 0x80 + 0x18 + 0xe0;
const SECTION_WORD_IN_THE_FIRST_SECTION: [u8; 2] = [0x03, 0x04];
const LIST_END_WORD: [u8; 2] = [0x01, 0x00];
const SECTION_WORDS_ADDED: usize = 1 << 20;
const HEAP_HELD_FOR_THE_LIST: u64 = 1 << 20;

fn with_words_before_the_list(file: &[u8], word: [u8; 2], count: usize) -> Vec<u8> {
    let added = 2 * count;
    let mut widened = file[..SUPPORT_AT].to_vec();
    widened.extend(std::iter::repeat_n(word, count).flatten());
    widened.extend_from_slice(&file[SUPPORT_AT..]);
    let added_u32 = u32::try_from(added).unwrap();
    let sections = usize::from(u16::from_le_bytes([widened[0x86], widened[0x87]]));
    for index in 0..sections {
        let raw_at = SECTION_TABLE_AT + 40 * index + 20;
        let start = u32::from_le_bytes(widened[raw_at..raw_at + 4].try_into().unwrap());
        if usize::try_from(start).unwrap() >= SUPPORT_AT {
            widened[raw_at..raw_at + 4].copy_from_slice(&(start + added_u32).to_le_bytes());
        }
    }
    widened
}

#[test]
fn an_fsg_section_list_of_a_million_entries_holds_no_memory_for_them() {
    let directory = scratch_directory("fsg-million-sections").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "fsg-million-sections").unwrap();

    let packed = Fsg131::of(&parts(2)).bytes();
    let listed = directory.join("listed");
    write_file(
        &listed,
        &with_words_before_the_list(
            &packed,
            SECTION_WORD_IN_THE_FIRST_SECTION,
            SECTION_WORDS_ADDED,
        ),
    )
    .unwrap();
    let ended_at_once = directory.join("ended-at-once");
    let mut unlisted = with_words_before_the_list(
        &packed,
        SECTION_WORD_IN_THE_FIRST_SECTION,
        SECTION_WORDS_ADDED,
    );
    unlisted[SUPPORT_AT..SUPPORT_AT + 2].copy_from_slice(&LIST_END_WORD);
    write_file(&ended_at_once, &unlisted).unwrap();

    let found = comparison_report_objects(&compiled.image, &["--every-match"], &listed, &directory)
        .unwrap();
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "a million sections the streams cannot fill give no child: {found:?}"
    );

    let listing = peak_heap_bytes_to_scan(&compiled.image, &listed, &directory).unwrap();
    let not_listing = peak_heap_bytes_to_scan(&compiled.image, &ended_at_once, &directory).unwrap();
    let held_for_the_list = listing.saturating_sub(not_listing);
    println!("peak heap bytes held for a million section words: {held_for_the_list}");
    assert!(
        held_for_the_list <= HEAP_HELD_FOR_THE_LIST,
        "{held_for_the_list} bytes held for the section list"
    );
}
