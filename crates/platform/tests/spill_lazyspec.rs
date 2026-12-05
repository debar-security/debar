#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use std::fs::{File, OpenOptions, TryLockError};
use std::num::NonZeroUsize;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit};
use debar_platform::spill::{
    CHUNK_BYTES, ChunkPlace, OpeningError, PAGE_BYTES, PageInChunk, SLOT_BYTES, Slot, Spill,
    SpillFile, SpillReadError, SpilledContent,
};

const MARKER: &[u8] = b"PLAIN-SPILLED-BYTES-";
const ANOTHER_USER: u32 = 54_321;

const STACK_CHUNK_SEVEN: ChunkPlace = ChunkPlace {
    content: SpilledContent::Stack,
    chunk: 7,
};

fn scratch_directory(test: &str) -> PathBuf {
    let directory = std::env::temp_dir()
        .join(format!("debar-spill-tests-{}", std::process::id()))
        .join(test);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn set_up(test: &str) -> Spill {
    Spill::set_up(&scratch_directory(test), NonZeroUsize::MIN).unwrap()
}

fn marked_chunk(length: usize) -> Vec<u8> {
    MARKER.iter().copied().cycle().take(length).collect()
}

fn page(index: usize) -> PageInChunk {
    PageInChunk::new(index).unwrap()
}

fn on_disk(spill: &Spill) -> File {
    let private = spill.private_directory();
    let link = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|link| {
            std::fs::read_link(link).is_ok_and(|target| {
                target.starts_with(private) && target.file_name().unwrap() != "lock"
            })
        })
        .unwrap();
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(&link)
        .unwrap()
}

fn raw_slot(file: &File, slot: u64) -> Vec<u8> {
    let mut bytes = vec![0; SLOT_BYTES];
    file.read_exact_at(&mut bytes, slot * SLOT_BYTES as u64)
        .unwrap();
    bytes
}

fn flip_byte(file: &File, offset: u64) {
    let mut byte = [0];
    file.read_exact_at(&mut byte, offset).unwrap();
    file.write_all_at(&[byte[0] ^ 0x01], offset).unwrap();
}

#[allow(clippy::needless_pass_by_value)]
fn does_not_open(outcome: Result<(), SpillReadError>) -> bool {
    matches!(
        outcome,
        Err(SpillReadError::NotOpened(OpeningError::DoesNotOpen { .. }))
    )
}

fn opens_page(
    file: &mut SpillFile,
    slot: u64,
    place: ChunkPlace,
    seal: debar_platform::spill::Seal,
    index: usize,
    length: usize,
) -> Result<Vec<u8>, SpillReadError> {
    let mut opened = vec![0xAA; length];
    file.open_page(Slot(slot), place, seal, page(index), &mut opened)
        .map(|()| opened)
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn bytes_spilled_to_disk_are_sealed_and_no_plain_byte_of_them_is_written() {
    let requirement = "Bytes Spilled To Disk Are Sealed, And No Plain Byte Of Them Is Written";
    let spill = set_up("sealed");
    let mut file = spill.file_for_a_scan().unwrap();
    let chunk = marked_chunk(CHUNK_BYTES);

    let first = file.seal_chunk(Slot(0), STACK_CHUNK_SEVEN, &chunk).unwrap();
    let second = file.seal_chunk(Slot(1), STACK_CHUNK_SEVEN, &chunk).unwrap();

    let disk = on_disk(&spill);
    let written = [raw_slot(&disk, 0), raw_slot(&disk, 1)].concat();
    assert_eq!(
        disk.metadata().unwrap().len(),
        2 * SLOT_BYTES as u64,
        "{requirement}"
    );
    assert!(
        !written
            .windows(8)
            .any(|window| MARKER.windows(8).any(|plain| plain == window)),
        "{requirement}: plain bytes reached the disk"
    );
    assert_ne!(
        raw_slot(&disk, 0),
        raw_slot(&disk, 1),
        "{requirement}: each seal differs"
    );
    for (slot, seal) in [(0, first), (1, second)] {
        let mut opened = vec![0; CHUNK_BYTES];
        file.open_chunk(Slot(slot), STACK_CHUNK_SEVEN, seal, &mut opened)
            .unwrap();
        assert_eq!(opened, chunk, "{requirement}");
    }
    let key = first_key_on_the_locked_key_page();
    assert!(
        !written.windows(key.len()).any(|window| window == key),
        "{requirement}: the key reached the disk"
    );
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    for (slot, seal_count) in [(0_u64, 0_u64), (1, 1)] {
        for page in [0_u32, 31] {
            let slot_start = slot as usize * SLOT_BYTES;
            let ciphertext_start = slot_start + page as usize * PAGE_BYTES;
            let tag_start = slot_start + CHUNK_BYTES + page as usize * 16;
            let mut opened = written[ciphertext_start..ciphertext_start + PAGE_BYTES].to_vec();
            let tag: [u8; 16] = written[tag_start..tag_start + 16].try_into().unwrap();
            let nonce: [u8; 12] = [&seal_count.to_be_bytes()[..], &page.to_be_bytes()]
                .concat()
                .try_into()
                .unwrap();
            let binding = [
                &[1_u8][..],
                &STACK_CHUNK_SEVEN.chunk.to_be_bytes(),
                &page.to_be_bytes(),
                &(PAGE_BYTES as u32).to_be_bytes(),
                &seal_count.to_be_bytes(),
            ]
            .concat();
            cipher
                .decrypt_inout_detached(
                    (&nonce).into(),
                    &binding,
                    opened.as_mut_slice().into(),
                    (&tag).into(),
                )
                .unwrap();
            let page_start = page as usize * PAGE_BYTES;
            assert_eq!(
                opened,
                chunk[page_start..page_start + PAGE_BYTES],
                "{requirement}: AES-256-GCM under the scan's key opens slot {slot}, page {page}"
            );
        }
    }

    let tail = marked_chunk(PAGE_BYTES + 100);
    let seal = file.seal_chunk(Slot(2), STACK_CHUNK_SEVEN, &tail).unwrap();
    assert_eq!(
        opens_page(&mut file, 2, STACK_CHUNK_SEVEN, seal, 1, 100).unwrap(),
        tail[PAGE_BYTES..],
        "{requirement}: a short chunk's last page opens at its own length"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn a_spilled_page_changed_on_disk_or_read_for_another_place_never_opens() {
    let requirement = "A Spilled Page Changed On Disk, Or Read For Another Place, Never Opens";
    let spill = set_up("tampered");
    let mut file = spill.file_for_a_scan().unwrap();
    let chunk = marked_chunk(CHUNK_BYTES);
    let seal = file.seal_chunk(Slot(1), STACK_CHUNK_SEVEN, &chunk).unwrap();
    let disk = on_disk(&spill);
    let slot_start = SLOT_BYTES as u64;

    for (index, place) in [
        (
            0,
            ChunkPlace {
                content: SpilledContent::Stack,
                chunk: 8,
            },
        ),
        (
            0,
            ChunkPlace {
                content: SpilledContent::StreamBytes,
                chunk: 7,
            },
        ),
    ] {
        let outcome = opens_page(&mut file, 1, place, seal, index, PAGE_BYTES).map(drop);
        assert!(does_not_open(outcome), "{requirement}: {place:?}");
    }
    assert!(opens_page(&mut file, 1, STACK_CHUNK_SEVEN, seal, 0, PAGE_BYTES).is_ok());
    let page_zero = raw_slot(&disk, 1);
    let tags_start = CHUNK_BYTES as u64;
    let mut page_one = vec![0; PAGE_BYTES];
    disk.read_exact_at(&mut page_one, slot_start + PAGE_BYTES as u64)
        .unwrap();
    let mut tag_one = [0; 16];
    disk.read_exact_at(&mut tag_one, slot_start + tags_start + 16)
        .unwrap();
    disk.write_all_at(&page_one, slot_start).unwrap();
    disk.write_all_at(&tag_one, slot_start + tags_start)
        .unwrap();
    let as_another_page =
        opens_page(&mut file, 1, STACK_CHUNK_SEVEN, seal, 0, PAGE_BYTES).map(drop);
    assert!(
        does_not_open(as_another_page),
        "{requirement}: another page"
    );
    disk.write_all_at(&page_zero, slot_start).unwrap();
    let shorter = opens_page(&mut file, 1, STACK_CHUNK_SEVEN, seal, 1, PAGE_BYTES - 1).map(drop);
    assert!(does_not_open(shorter), "{requirement}: another length");

    let ciphertext_byte = slot_start + 5;
    let tag_byte = slot_start + CHUNK_BYTES as u64 + 3 * 16 + 2;
    for (changed, page_index) in [(ciphertext_byte, 0), (tag_byte, 3)] {
        flip_byte(&disk, changed);
        let mut opened = vec![0xAA; PAGE_BYTES];
        let outcome = file.open_page(
            Slot(1),
            STACK_CHUNK_SEVEN,
            seal,
            page(page_index),
            &mut opened,
        );
        assert!(
            does_not_open(outcome),
            "{requirement}: byte {changed} changed"
        );
        assert!(
            opened.iter().all(|byte| *byte == 0),
            "{requirement}: a page that does not open gives none of its bytes"
        );
        let mut whole = vec![0; CHUNK_BYTES];
        let outcome = file.open_chunk(Slot(1), STACK_CHUNK_SEVEN, seal, &mut whole);
        assert!(
            does_not_open(outcome),
            "{requirement}: the chunk around byte {changed}"
        );
        flip_byte(&disk, changed);
    }

    disk.set_len(slot_start + 100).unwrap();
    let mut whole = vec![0; CHUNK_BYTES];
    assert!(
        matches!(
            file.open_chunk(Slot(1), STACK_CHUNK_SEVEN, seal, &mut whole),
            Err(SpillReadError::Unreadable { .. })
        ),
        "{requirement}: a shortened file is unreadable"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn a_spilled_page_opens_only_with_its_chunks_last_seal() {
    let requirement = "A Spilled Page Opens Only With Its Chunk's Last Seal";
    let spill = set_up("replayed");
    let mut file = spill.file_for_a_scan().unwrap();
    let chunk = marked_chunk(CHUNK_BYTES);
    let disk = on_disk(&spill);

    let older = file.seal_chunk(Slot(0), STACK_CHUNK_SEVEN, &chunk).unwrap();
    let older_ciphertext = raw_slot(&disk, 0);
    let last = file.seal_chunk(Slot(0), STACK_CHUNK_SEVEN, &chunk).unwrap();
    assert_ne!(older, last, "{requirement}: sealing again gives a new seal");
    assert!(opens_page(&mut file, 0, STACK_CHUNK_SEVEN, last, 0, PAGE_BYTES).is_ok());
    let outdated = opens_page(&mut file, 0, STACK_CHUNK_SEVEN, older, 0, PAGE_BYTES).map(drop);
    assert!(does_not_open(outdated), "{requirement}: an older seal");

    disk.write_all_at(&older_ciphertext, 0).unwrap();
    for index in [0, 31] {
        let replayed =
            opens_page(&mut file, 0, STACK_CHUNK_SEVEN, last, index, PAGE_BYTES).map(drop);
        assert!(
            does_not_open(replayed),
            "{requirement}: older ciphertext, page {index}"
        );
    }

    file.seal_chunk(Slot(0), STACK_CHUNK_SEVEN, &chunk).unwrap();
    let current = file.seal_chunk(Slot(1), STACK_CHUNK_SEVEN, &chunk).unwrap();
    let slot_one = raw_slot(&disk, 1);
    let latest_of_slot_zero = file.seal_chunk(Slot(0), STACK_CHUNK_SEVEN, &chunk).unwrap();
    assert!(opens_page(&mut file, 1, STACK_CHUNK_SEVEN, current, 0, PAGE_BYTES).is_ok());
    disk.write_all_at(&slot_one, 0).unwrap();
    let moved = opens_page(
        &mut file,
        0,
        STACK_CHUNK_SEVEN,
        latest_of_slot_zero,
        0,
        PAGE_BYTES,
    )
    .map(drop);
    assert!(
        does_not_open(moved),
        "{requirement}: another slot's ciphertext"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn the_private_spill_directory_is_made_under_a_random_name_for_this_user_alone_and_locked_while_in_use()
 {
    let requirement = "The Private Spill Directory Is Made Under A Random Name, For This User Alone, And Locked While In Use";
    let spill_directory = scratch_directory("private");
    let first = Spill::set_up(&spill_directory, NonZeroUsize::MIN).unwrap();
    let second = Spill::set_up(&spill_directory, NonZeroUsize::MIN).unwrap();

    for spill in [&first, &second] {
        let private = spill.private_directory();
        assert_eq!(private.parent().unwrap(), spill_directory, "{requirement}");
        let name = private.file_name().unwrap().to_str().unwrap();
        let random = name.strip_prefix("debar-spill-").unwrap();
        assert_eq!(random.len(), 32, "{requirement}: {name}");
        assert!(
            random.bytes().all(|digit| digit.is_ascii_hexdigit()),
            "{requirement}"
        );
        let found = std::fs::symlink_metadata(private).unwrap();
        assert!(found.is_dir(), "{requirement}");
        assert_eq!(found.permissions().mode() & 0o7777, 0o700, "{requirement}");
        let lock = File::open(private.join("lock")).unwrap();
        assert!(
            matches!(lock.try_lock(), Err(TryLockError::WouldBlock)),
            "{requirement}: the lock is held"
        );
    }
    assert_ne!(
        first.private_directory(),
        second.private_directory(),
        "{requirement}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn setting_up_the_spill_removes_spill_directories_left_by_ended_processes_and_nothing_else() {
    let requirement =
        "Setting Up The Spill Removes Spill Directories Left By Ended Processes, And Nothing Else";
    let spill_directory = scratch_directory("sweep");
    let live = Spill::set_up(&spill_directory, NonZeroUsize::MIN).unwrap();
    let left_with_its_lock = left_directory(
        &spill_directory,
        "0123456789abcdef0123456789abcdef",
        0o700,
        true,
    );
    let left_without_a_lock = left_directory(
        &spill_directory,
        "fedcba9876543210fedcba9876543210",
        0o700,
        false,
    );
    let open_to_others = left_directory(
        &spill_directory,
        "00000000000000000000000000000000",
        0o755,
        true,
    );
    let not_a_spill_name = left_directory(
        &spill_directory,
        "not-hexadecimal-at-all-not-hex00",
        0o700,
        false,
    );
    let elsewhere = scratch_directory("sweep-elsewhere");
    let reached_through_a_link =
        left_directory(&elsewhere, "11111111111111111111111111111111", 0o700, false);
    let link = spill_directory.join("debar-spill-22222222222222222222222222222222");
    std::os::unix::fs::symlink(&reached_through_a_link, &link).unwrap();
    let another_users = left_directory(
        &spill_directory,
        "33333333333333333333333333333333",
        0o700,
        false,
    );
    let owned_by_another_user =
        std::os::unix::fs::chown(&another_users, Some(ANOTHER_USER), None).is_ok();

    let sweeping = Spill::set_up(&spill_directory, NonZeroUsize::MIN).unwrap();

    assert!(
        !left_with_its_lock.exists(),
        "{requirement}: its lock was free"
    );
    assert!(
        !left_without_a_lock.exists(),
        "{requirement}: it had no lock"
    );
    for kept in [
        live.private_directory(),
        sweeping.private_directory(),
        &open_to_others,
        &not_a_spill_name,
        &reached_through_a_link,
        &link,
    ] {
        assert!(
            kept.symlink_metadata().is_ok(),
            "{requirement}: {} was removed",
            kept.display()
        );
    }
    if owned_by_another_user {
        assert!(another_users.exists(), "{requirement}: another user's");
    }
}

fn left_directory(parent: &Path, random: &str, mode: u32, with_lock: bool) -> PathBuf {
    let directory = parent.join(format!("debar-spill-{random}"));
    std::fs::create_dir(&directory).unwrap();
    if with_lock {
        std::fs::write(directory.join("lock"), b"").unwrap();
    }
    std::fs::write(directory.join("spill-left"), b"sealed bytes").unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
    directory
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn a_spill_file_leaves_no_name_in_the_spill_directory() {
    let requirement = "A Spill File Leaves No Name In The Spill Directory";
    let spill = set_up("unnamed");
    let mut file = spill.file_for_a_scan().unwrap();
    file.seal_chunk(Slot(0), STACK_CHUNK_SEVEN, &marked_chunk(CHUNK_BYTES))
        .unwrap();

    let names: Vec<_> = std::fs::read_dir(spill.private_directory())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();

    assert_eq!(names, ["lock"], "{requirement}");
    assert_eq!(
        on_disk(&spill).metadata().unwrap().nlink(),
        0,
        "{requirement}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn spill_keys_are_locked_in_memory_and_kept_out_of_core_dumps() {
    let requirement = "Spill Keys Are Locked In Memory And Kept Out Of Core Dumps";
    let before = locked_mappings_kept_out_of_core_dumps();

    let spill = set_up("keys");
    let during = locked_mappings_kept_out_of_core_dumps();
    drop(spill);

    assert_eq!(during, before + 1, "{requirement}");
    assert_eq!(
        locked_mappings_kept_out_of_core_dumps(),
        before,
        "{requirement}"
    );
}

fn first_key_on_the_locked_key_page() -> Vec<u8> {
    let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut mapping_start = None;
    let mut key_page_start = None;
    for line in maps.lines() {
        if let Some((range, _)) = line.split_once(' ')
            && let Some((start, _)) = range.split_once('-')
            && let Ok(start) = u64::from_str_radix(start, 16)
        {
            mapping_start = Some(start);
        }
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            let flags: Vec<&str> = flags.split_whitespace().collect();
            if flags.contains(&"lo") && flags.contains(&"dd") {
                assert!(key_page_start.is_none(), "one key page is expected");
                key_page_start = mapping_start;
            }
        }
    }
    let mut key = vec![0; 32];
    File::open("/proc/self/mem")
        .unwrap()
        .read_exact_at(&mut key, key_page_start.unwrap())
        .unwrap();
    assert_ne!(key, [0; 32], "the scan's key is in the first slot");
    key
}

fn locked_mappings_kept_out_of_core_dumps() -> usize {
    std::fs::read_to_string("/proc/self/smaps")
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("VmFlags:"))
        .filter(|flags| {
            let flags: Vec<&str> = flags.split_whitespace().collect();
            flags.contains(&"lo") && flags.contains(&"dd")
        })
        .count()
}
