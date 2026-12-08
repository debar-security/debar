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
use debar_platform::spill::{RearrangeableBy, SpillSetupError, SweepOutcome};

const MARKER: &[u8] = b"PLAIN-SPILLED-BYTES-";
const ANOTHER_USER: u32 = 54_321;
const AES_256_KEY_SCHEDULE_BYTES: usize = 240;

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
    set_up_in(&scratch_directory(test), 1)
}

fn set_up_in(spill_directory: &Path, scans_at_once: usize) -> Spill {
    let spill = Spill::in_directory(spill_directory, NonZeroUsize::new(scans_at_once).unwrap());
    spill.set_up().unwrap();
    spill
}

fn marked_chunk(length: usize) -> Vec<u8> {
    MARKER.iter().copied().cycle().take(length).collect()
}

fn page(index: usize) -> PageInChunk {
    PageInChunk::new(index).unwrap()
}

fn on_disk(spill: &Spill) -> File {
    let private = spill.private_directory().unwrap();
    let link = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|link| {
            std::fs::read_link(link).is_ok_and(|target| {
                target.starts_with(&private)
                    && target != private
                    && target.file_name().unwrap() != "lock"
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

fn does_not_open(outcome: &Result<(), SpillReadError>) -> bool {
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
    let key_page = locked_key_pages().pop().unwrap();
    let opens_page_zero_of_slot_zero = |key: &[u8], length_bound: u32| {
        let mut opened = written[..PAGE_BYTES].to_vec();
        let tag: [u8; 16] = written[CHUNK_BYTES..CHUNK_BYTES + 16].try_into().unwrap();
        let nonce = [0_u8; 12];
        let binding = [
            &[1_u8][..],
            &STACK_CHUNK_SEVEN.chunk.to_be_bytes(),
            &0_u32.to_be_bytes(),
            &length_bound.to_be_bytes(),
            &0_u64.to_be_bytes(),
        ]
        .concat();
        Aes256Gcm::new_from_slice(key)
            .unwrap()
            .decrypt_inout_detached(
                (&nonce).into(),
                &binding,
                opened.as_mut_slice().into(),
                (&tag).into(),
            )
            .map(|()| opened)
    };
    let key = key_page
        .windows(32)
        .find(|candidate| opens_page_zero_of_slot_zero(candidate, PAGE_BYTES as u32).is_ok())
        .expect("the scan's cipher, and so its key, is on its locked key page")
        .to_vec();
    assert_eq!(
        opens_page_zero_of_slot_zero(&key, PAGE_BYTES as u32).unwrap(),
        chunk[..PAGE_BYTES],
        "{requirement}: AES-256-GCM under the scan's key opens the page"
    );
    assert!(
        opens_page_zero_of_slot_zero(&key, PAGE_BYTES as u32 - 1).is_err(),
        "{requirement}: the page's length is bound in its associated data"
    );
    assert!(
        !written.windows(key.len()).any(|window| window == key),
        "{requirement}: the key reached the disk"
    );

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
        assert!(does_not_open(&outcome), "{requirement}: {place:?}");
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
        does_not_open(&as_another_page),
        "{requirement}: another page"
    );
    disk.write_all_at(&page_zero, slot_start).unwrap();
    let shorter = opens_page(&mut file, 1, STACK_CHUNK_SEVEN, seal, 1, PAGE_BYTES - 1).map(drop);
    assert!(does_not_open(&shorter), "{requirement}: another length");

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
            does_not_open(&outcome),
            "{requirement}: byte {changed} changed"
        );
        assert!(
            opened.iter().all(|byte| *byte == 0),
            "{requirement}: a page that does not open gives none of its bytes"
        );
        let mut whole = vec![0; CHUNK_BYTES];
        let outcome = file.open_chunk(Slot(1), STACK_CHUNK_SEVEN, seal, &mut whole);
        assert!(
            does_not_open(&outcome),
            "{requirement}: the chunk around byte {changed}"
        );
        flip_byte(&disk, changed);
    }

    disk.set_len(slot_start + PAGE_BYTES as u64 + 100).unwrap();
    assert!(
        matches!(
            opens_page(&mut file, 1, STACK_CHUNK_SEVEN, seal, 1, PAGE_BYTES),
            Err(SpillReadError::Unreadable { .. })
        ),
        "{requirement}: a page the shortened file cut is unreadable"
    );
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
    assert!(does_not_open(&outdated), "{requirement}: an older seal");

    disk.write_all_at(&older_ciphertext, 0).unwrap();
    for index in [0, 31] {
        let replayed =
            opens_page(&mut file, 0, STACK_CHUNK_SEVEN, last, index, PAGE_BYTES).map(drop);
        assert!(
            does_not_open(&replayed),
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
        does_not_open(&moved),
        "{requirement}: another slot's ciphertext"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn the_private_spill_directory_is_made_under_a_random_name_for_this_user_alone_and_locked_while_in_use()
 {
    let requirement = "The Private Spill Directory Is Made Under A Random Name, For This User Alone, And Locked While In Use";
    let spill_directory = scratch_directory("private");
    let lazy = Spill::in_directory(&spill_directory, NonZeroUsize::MIN);
    assert!(lazy.private_directory().is_none(), "{requirement}");
    assert_eq!(
        std::fs::read_dir(&spill_directory).unwrap().count(),
        0,
        "{requirement}: nothing is made before a spill file is asked for"
    );
    let first_file = lazy.file_for_a_scan().unwrap();
    let second = set_up_in(&spill_directory, 1);

    for spill in [&lazy, &second] {
        let private = spill.private_directory().unwrap();
        assert_eq!(private.parent().unwrap(), spill_directory, "{requirement}");
        let name = private.file_name().unwrap().to_str().unwrap();
        let random = name.strip_prefix("debar-spill-").unwrap();
        assert_eq!(random.len(), 32, "{requirement}: {name}");
        assert!(
            random.bytes().all(|digit| digit.is_ascii_hexdigit()),
            "{requirement}"
        );
        let found = std::fs::symlink_metadata(&private).unwrap();
        assert!(found.is_dir(), "{requirement}");
        assert_eq!(found.permissions().mode() & 0o7777, 0o700, "{requirement}");
        let lock = File::open(private.join("lock")).unwrap();
        assert!(
            matches!(lock.try_lock(), Err(TryLockError::WouldBlock)),
            "{requirement}: the lock is held"
        );
    }
    assert_ne!(
        lazy.private_directory(),
        second.private_directory(),
        "{requirement}"
    );

    let removed = second.private_directory().unwrap();
    std::fs::remove_dir_all(&removed).unwrap();
    let mut file = second.file_for_a_scan().unwrap();
    let remade = second.private_directory().unwrap();
    assert_ne!(remade, removed, "{requirement}: a new name");
    assert!(remade.is_dir(), "{requirement}: made again");
    file.seal_chunk(Slot(0), STACK_CHUNK_SEVEN, &marked_chunk(100))
        .unwrap();
    drop(first_file);

    a_directory_put_at_its_name_takes_no_spill_file(requirement);
    substitutions_at_its_being_made_name_draw_another(requirement);

    let racing = scratch_directory("private-race");
    std::thread::scope(|scope| {
        let setting_up: Vec<_> = (0..16)
            .map(|_| scope.spawn(|| set_up_in(&racing, 1)))
            .collect();
        let spills: Vec<Spill> = setting_up
            .into_iter()
            .map(|setting_up| setting_up.join().unwrap())
            .collect();
        for spill in &spills {
            let private = spill.private_directory().unwrap();
            let lock = File::open(private.join("lock")).unwrap();
            assert!(
                matches!(lock.try_lock(), Err(TryLockError::WouldBlock)),
                "{requirement}: every one of sixteen set up at once keeps its own, locked"
            );
        }
        let made = std::fs::read_dir(&racing).unwrap().count();
        assert_eq!(made, 16, "{requirement}: nothing else is left behind");
    });
}

fn substitutions_at_its_being_made_name_draw_another(requirement: &str) {
    const MOST_SUBSTITUTIONS: usize = 8;
    let spill_directory = scratch_directory("private-being-made-substituted");
    let elsewhere = scratch_directory("private-being-made-elsewhere");
    let setting_up_done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let substituting = scope.spawn(|| {
            let mut put = Vec::new();
            while put.len() < MOST_SUBSTITUTIONS
                && !setting_up_done.load(std::sync::atomic::Ordering::Relaxed)
            {
                for entry in std::fs::read_dir(&spill_directory).unwrap() {
                    let name = entry.unwrap().file_name();
                    if !name.to_string_lossy().starts_with("debar-spill-making-") {
                        continue;
                    }
                    let being_made = spill_directory.join(&name);
                    let stashed = elsewhere.with_file_name(format!("stashed-{}", put.len()));
                    if std::fs::rename(&being_made, &stashed).is_ok()
                        && std::os::unix::fs::symlink(&elsewhere, &being_made).is_ok()
                    {
                        put.push(name);
                    }
                }
            }
            put
        });
        let spills: Vec<Spill> = (0..16).map(|_| set_up_in(&spill_directory, 1)).collect();
        setting_up_done.store(true, std::sync::atomic::Ordering::Relaxed);
        let put = substituting.join().unwrap();
        for spill in &spills {
            let private = spill.private_directory().unwrap();
            assert!(
                std::fs::symlink_metadata(&private).unwrap().is_dir(),
                "{requirement}: every set-up spill holds a directory it made"
            );
        }
        assert_eq!(
            std::fs::read_dir(&elsewhere).unwrap().count(),
            0,
            "{requirement}: nothing is made through a link put at its name ({} put)",
            put.len()
        );
    });
}

fn a_directory_put_at_its_name_takes_no_spill_file(requirement: &str) {
    let spill_directory = scratch_directory("private-substituted");
    let spill = set_up_in(&spill_directory, 1);
    let private = spill.private_directory().unwrap();
    let moved_away = spill_directory.join("moved-away");
    std::fs::rename(&private, &moved_away).unwrap();
    std::fs::create_dir(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();

    let open_before = open_descriptors();
    let mut file = spill.file_for_a_scan().unwrap();
    file.seal_chunk(Slot(0), STACK_CHUNK_SEVEN, &marked_chunk(100))
        .unwrap();
    let spill_files: Vec<PathBuf> = open_descriptors()
        .into_iter()
        .filter(|(descriptor, _)| !open_before.iter().any(|(before, _)| before == descriptor))
        .map(|(_, target)| target)
        .collect();

    assert_eq!(
        spill_files.len(),
        1,
        "{requirement}: one spill file is opened: {spill_files:?}"
    );
    for target in &spill_files {
        assert_eq!(
            target.parent(),
            Some(moved_away.as_path()),
            "{requirement}: the spill file is made in the directory it locked, not {}",
            target.display()
        );
        assert!(
            !target.starts_with(&private),
            "{requirement}: a directory put at its name receives no spill file"
        );
    }
    assert_eq!(
        std::fs::read_dir(&private).unwrap().count(),
        0,
        "{requirement}: a directory put at its name receives nothing"
    );
}

fn open_descriptors() -> Vec<(std::ffi::OsString, PathBuf)> {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let target = std::fs::read_link(entry.path()).ok()?;
            (!target.starts_with("/proc")).then(|| (entry.file_name(), target))
        })
        .collect()
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn setting_up_the_spill_removes_spill_directories_left_by_ended_processes_and_nothing_else() {
    let requirement =
        "Setting Up The Spill Removes Spill Directories Left By Ended Processes, And Nothing Else";
    let spill_directory = scratch_directory("sweep");
    let live = set_up_in(&spill_directory, 1);
    let left_with_its_lock = left_directory(
        &spill_directory,
        "0123456789abcdef0123456789abcdef",
        0o700,
        true,
    );
    std::fs::create_dir_all(left_with_its_lock.join("nested/deeper")).unwrap();
    std::fs::write(left_with_its_lock.join("nested/deeper/spill-old"), b"x").unwrap();
    let left_without_a_lock = left_directory(
        &spill_directory,
        "fedcba9876543210fedcba9876543210",
        0o700,
        false,
    );
    let another_users = left_directory(
        &spill_directory,
        "33333333333333333333333333333333",
        0o700,
        false,
    );
    std::os::unix::fs::chown(&another_users, Some(ANOTHER_USER), None)
        .expect("the toolchain runs as root, which may give a directory to another user");

    let left_half_made = left_directory(
        &spill_directory,
        "66666666666666666666666666666666",
        0o700,
        false,
    );
    let half_made = spill_directory.join("debar-spill-making-66666666666666666666666666666666");
    std::fs::rename(&left_half_made, &half_made).unwrap();

    let (kept_whoever_sweeps, _makers_lock) = left_where_no_sweep_may_remove_them(&spill_directory);

    let sweeping = set_up_in(&spill_directory, 1);

    assert!(!half_made.exists(), "{requirement}: left half made");
    assert_eq!(
        sweeping.sweep(),
        Some(SweepOutcome {
            removed: 3,
            not_checked: 3,
            not_removed: Vec::new(),
        }),
        "{requirement}: the link, the file and the malformed lock could not be checked"
    );
    let later = set_up_in(&spill_directory, 1);
    assert_eq!(
        later.sweep().map(|swept| swept.not_checked),
        Some(3),
        "{requirement}: a malformed leftover never stops a later setup"
    );
    assert!(
        !left_with_its_lock.exists(),
        "{requirement}: its lock was free"
    );
    assert!(
        !left_without_a_lock.exists(),
        "{requirement}: it had no lock"
    );
    for kept in [
        live.private_directory().unwrap(),
        sweeping.private_directory().unwrap(),
    ]
    .into_iter()
    .chain(kept_whoever_sweeps)
    {
        assert!(
            kept.symlink_metadata().is_ok(),
            "{requirement}: {} was removed",
            kept.display()
        );
    }
    assert!(another_users.exists(), "{requirement}: another user's");
}

fn left_where_no_sweep_may_remove_them(spill_directory: &Path) -> (Vec<PathBuf>, File) {
    let open_to_others = left_directory(
        spill_directory,
        "00000000000000000000000000000000",
        0o755,
        true,
    );
    let not_a_spill_name = left_directory(
        spill_directory,
        "not-hexadecimal-at-all-not-hex00",
        0o700,
        false,
    );
    let elsewhere = scratch_directory("sweep-elsewhere");
    let reached_through_a_link =
        left_directory(&elsewhere, "11111111111111111111111111111111", 0o700, false);
    let link = spill_directory.join("debar-spill-22222222222222222222222222222222");
    std::os::unix::fs::symlink(&reached_through_a_link, &link).unwrap();
    let a_file_named_as_one = spill_directory.join("debar-spill-44444444444444444444444444444444");
    std::fs::write(&a_file_named_as_one, b"not a directory").unwrap();
    let still_being_made =
        spill_directory.join("debar-spill-making-55555555555555555555555555555555");
    std::fs::create_dir(&still_being_made).unwrap();
    std::fs::set_permissions(&still_being_made, std::fs::Permissions::from_mode(0o700)).unwrap();
    let makers_lock = File::create(still_being_made.join("lock")).unwrap();
    makers_lock.lock().unwrap();
    let with_a_malformed_lock = left_directory(
        spill_directory,
        "77777777777777777777777777777777",
        0o700,
        false,
    );
    std::fs::create_dir(with_a_malformed_lock.join("lock")).unwrap();

    (
        vec![
            open_to_others,
            not_a_spill_name,
            reached_through_a_link,
            link,
            a_file_named_as_one,
            still_being_made,
            with_a_malformed_lock,
        ],
        makers_lock,
    )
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

    let names: Vec<_> = std::fs::read_dir(spill.private_directory().unwrap())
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
fn a_spill_directory_another_user_could_rearrange_is_refused() {
    let requirement = "A Spill Directory Another User Could Rearrange Is Refused";
    let refused = |spill_directory: &Path| {
        let spill = Spill::in_directory(spill_directory, NonZeroUsize::MIN);
        let outcome = spill.set_up();
        assert!(
            std::fs::read_dir(spill_directory).unwrap().next().is_none(),
            "{requirement}: nothing is made in {}",
            spill_directory.display()
        );
        match outcome {
            Err(SpillSetupError::SpillDirectoryNotTrusted {
                spill_directory: named,
                because,
            }) => {
                assert_eq!(named, spill_directory, "{requirement}");
                because
            }
            other => panic!("{requirement}: {other:?}"),
        }
    };

    let owned_by_another = scratch_directory("trust-another-owner");
    std::os::unix::fs::chown(&owned_by_another, Some(ANOTHER_USER), None).unwrap();
    assert_eq!(
        refused(&owned_by_another),
        RearrangeableBy::ItsOwner(ANOTHER_USER),
        "{requirement}: owned by another user"
    );

    for writable in [0o777, 0o770, 0o707] {
        let spill_directory = scratch_directory(&format!("trust-writable-{writable:o}"));
        std::fs::set_permissions(&spill_directory, std::fs::Permissions::from_mode(writable))
            .unwrap();
        assert_eq!(
            refused(&spill_directory),
            RearrangeableBy::AnyoneWhoMayWriteIt,
            "{requirement}: mode {writable:o} without its sticky bit"
        );
        std::fs::set_permissions(
            &spill_directory,
            std::fs::Permissions::from_mode(writable | 0o1000),
        )
        .unwrap();
        set_up_in(&spill_directory, 1);
    }

    let reached = scratch_directory("trust-reached-through-a-link");
    let link = reached.with_file_name("trust-link");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&reached, &link).unwrap();
    let spill = set_up_in(&link, 1);
    assert!(
        spill.private_directory().unwrap().starts_with(&link),
        "{requirement}: a path through a link to a trusted directory is used"
    );
    assert_eq!(
        std::fs::read_dir(&reached).unwrap().count(),
        1,
        "{requirement}"
    );

    let shared = scratch_directory("trust-shared-reached-through-a-link");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    let link_to_shared = shared.with_file_name("trust-link-to-shared");
    let _ = std::fs::remove_file(&link_to_shared);
    std::os::unix::fs::symlink(&shared, &link_to_shared).unwrap();
    let spill = Spill::in_directory(&link_to_shared, NonZeroUsize::MIN);
    assert!(
        matches!(
            spill.set_up(),
            Err(SpillSetupError::SpillDirectoryNotTrusted {
                because: RearrangeableBy::AnyoneWhoMayWriteIt,
                ..
            })
        ),
        "{requirement}: the directory a link reaches is what is checked"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory or read /proc")]
fn spill_keys_are_locked_in_memory_and_kept_out_of_core_dumps() {
    let requirement = "Spill Keys Are Locked In Memory And Kept Out Of Core Dumps";
    let before = locked_key_pages().len();

    let spill = set_up_in(&scratch_directory("keys"), 3);
    assert_eq!(
        locked_key_pages().len(),
        before + 3,
        "{requirement}: a locked page for each scan at once"
    );
    let files: Vec<SpillFile> = (0..3).map(|_| spill.file_for_a_scan().unwrap()).collect();
    assert!(
        locked_key_pages().iter().all(
            |page| page.iter().filter(|byte| **byte != 0).count() >= AES_256_KEY_SCHEDULE_BYTES
        ),
        "{requirement}: each scan's cipher, its key schedule and not only its key, is on a page of its own"
    );
    drop(files);
    assert!(
        locked_key_pages()
            .iter()
            .all(|page| page.iter().all(|byte| *byte == 0)),
        "{requirement}: a page given back is wiped"
    );
    drop(spill);

    assert_eq!(locked_key_pages().len(), before, "{requirement}");
}

fn locked_key_pages() -> Vec<Vec<u8>> {
    let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let memory = File::open("/proc/self/mem").unwrap();
    let mut range = None;
    let mut page_bytes = None;
    let mut pages = Vec::new();
    for line in maps.lines() {
        if let Some((addresses, _)) = line.split_once(' ')
            && let Some((start, end)) = addresses.split_once('-')
            && let (Ok(start), Ok(end)) =
                (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        {
            range = Some((start, end));
        }
        if let Some(size) = line.strip_prefix("KernelPageSize:") {
            let kibibytes: usize = size.trim().trim_end_matches(" kB").parse().unwrap();
            page_bytes = Some(kibibytes * 1024);
        }
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            let flags: Vec<&str> = flags.split_whitespace().collect();
            if flags.contains(&"lo") && flags.contains(&"dd") {
                let (start, end) = range.unwrap();
                let mut region = vec![0; (end - start) as usize];
                memory.read_exact_at(&mut region, start).unwrap();
                pages.extend(region.chunks(page_bytes.unwrap()).map(<[u8]>::to_vec));
            }
        }
    }
    pages
}
