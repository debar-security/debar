#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use acceptance::bzip2_files::bzip2_file;
use acceptance::excel_workbook::{picture_record, workbook_with_pictures};
use acceptance::largest_file::{
    EXPRESSIONS_TO_THE_END, LARGEST_FILE, expressions_to_the_end, matched_only_to_the_end,
};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::produced_bytes::{
    BYTES_NO_TEXT_HOLDS, NONE_HELD, UNBOUNDED, a_member_decoded_past_the_held_room, ended_complete,
    first_difference, hands_matching_a_part_whole, produced_bytes_corpus, seen_by_signatures,
    seen_by_signatures_within, shortest_scan_time_seen_whole, stopped_sooner_after_spilling,
};
use acceptance::read_ahead_memory::{
    DEFAULT_READ_AHEAD_BYTES, PAGE_BYTES, pages_and_bookkeeping_kept_open,
};
use acceptance::root_trusted_executable::RootTrustedExecutable;
use acceptance::rtf_document::{hex, ole1_header};
use acceptance::seven_zip_archive::start_header;
use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::xml_document::Language;
use acceptance::zip_archive::{Member, zip_archive};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[path = "builders/encrypted_pdf.rs"]
#[allow(dead_code, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod encrypted_pdf;

#[path = "builders/files_filling_two_states.rs"]
#[allow(clippy::arithmetic_side_effects)]
mod files_filling_two_states;

#[path = "builders/iso_9660_image.rs"]
#[allow(dead_code, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod iso_9660_image;

#[path = "builders/lha_archive.rs"]
#[allow(
    dead_code,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod lha_archive;

#[path = "builders/nested_archives.rs"]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod nested_archives;

#[path = "builders/pictures.rs"]
mod pictures;

#[path = "builders/rar3_compression.rs"]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod rar3_compression;

#[path = "builders/rar_archive.rs"]
#[allow(
    dead_code,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod rar_archive;

use acceptance::image_swap_cost::{
    ImagePlacement, memory_held, memory_held_writing_a_reservation, swap_cost,
};
use acceptance::windows_executable::{
    VersionResource, WindowsExecutable, WindowsSection, program_with_versions, utf16,
};
use acceptance::{
    CompiledImage, ScanHoldingProducedBytes, compile, instructions_to_scan_one_small_file,
    lowercase_hex, median_seconds_to_scan_one_small_file, memory_backed_directory,
    memory_once_ready, native_scan_under_massif, official_image, peak_heap_bytes_to_scan,
    scan_holding_produced_bytes, scan_holding_produced_bytes_reading_ahead, scratch_directory,
    temporary_directory, write_file,
};
use files_filling_two_states::{
    archive_arming_every_part_around, bytes_arming_every_part,
    file_arming_every_part_before_an_archive_of, page_of_a_large_script, picture_decoded_whole,
    signatures_each_arming_a_part,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use iso_9660_image::{OrderOnTheDisc, a_disc_of};
use nested_archives::{
    cabinet_of_records_holding, nested, rar_filling_its_filter_list_holding, seven_zip_holding,
};

const READY_BUDGET_INSTRUCTIONS: u64 = 50_000_000;
const IMAGE_RESIDENT_ONCE_READY_BYTES: u64 = 512 * 1024;
const PRIVATE_MEMORY_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
const OPEN_A_NEWER_IMAGE_BUDGET_INSTRUCTIONS: u64 = 600_000;
const SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES: u64 = 256 * 1024;
const SCAN_MEMORY_BUDGET_BYTES: u64 = 32 * 1024 * 1024;
const MEBIBYTE: usize = 1024 * 1024;
const OBJECT_STREAM_BYTES: usize = MEBIBYTE;
const FEW_OBJECT_STREAMS: usize = 4;
const MANY_OBJECT_STREAMS: usize = 40;

#[test]
fn debar_is_ready_to_scan_within_50_ms_of_starting_with_every_pinned_database_in_its_image() {
    const REQUIREMENT: &str =
        "Debar Is Ready To Scan Within 50 ms Of Starting, With Every Pinned Database In Its Image";
    let official = official_image().unwrap();
    let directory = scratch_directory("ready-within-budget").unwrap();

    let instructions = instructions_to_scan_one_small_file(&official.image, &directory).unwrap();
    let memory = memory_once_ready(&official.image, &directory).unwrap();
    let median = median_seconds_to_scan_one_small_file(&official.image, &directory).unwrap();

    println!("{REQUIREMENT}: wall-clock median, recorded and not gated: {median:.4} s");
    println!("instructions to start, become ready and scan one small file: {instructions}");
    println!(
        "image bytes resident once ready: {}",
        memory.image_resident_bytes
    );
    assert!(
        instructions <= READY_BUDGET_INSTRUCTIONS,
        "{REQUIREMENT}: {instructions} instructions"
    );
    assert!(
        memory.image_resident_bytes <= IMAGE_RESIDENT_ONCE_READY_BYTES,
        "{REQUIREMENT}: {} image bytes resident",
        memory.image_resident_bytes
    );
}

#[test]
fn debar_holds_at_most_64_mib_of_private_memory_once_ready() {
    const REQUIREMENT: &str = "Debar Holds At Most 64 MiB Of Private Memory Once Ready";
    let official = official_image().unwrap();
    let directory = scratch_directory("private-memory").unwrap();

    let memory = memory_once_ready(&official.image, &directory).unwrap();

    println!("private bytes once ready: {}", memory.private_bytes);
    assert!(
        memory.private_bytes <= PRIVATE_MEMORY_BUDGET_BYTES,
        "{REQUIREMENT}: {} private bytes",
        memory.private_bytes
    );
}

#[test]
fn opening_a_newer_image_takes_at_most_600_000_instructions() {
    const REQUIREMENT: &str = "Opening A Newer Image Takes At Most 600,000 Instructions";
    let official = official_image().unwrap();
    let measured: Vec<(acceptance::ScratchDirectory, ImagePlacement, u64)> =
        served_from_each_placement("open-a-newer-image")
            .into_iter()
            .map(|served_from| {
                let cost = swap_cost(&official.image, &served_from).unwrap();
                println!(
                    "instructions to open a newer image served from {}: {}",
                    served_from.display(),
                    cost.instructions_to_open_the_newer
                );
                (
                    served_from,
                    cost.memory.image_placement,
                    cost.instructions_to_open_the_newer,
                )
            })
            .collect();
    assert_the_placements_differ(
        REQUIREMENT,
        measured.iter().map(|(_, placement, _)| *placement),
    );
    for (served_from, _, instructions) in measured {
        assert!(
            instructions <= OPEN_A_NEWER_IMAGE_BUDGET_INSTRUCTIONS,
            "{REQUIREMENT}: {instructions} instructions from {}",
            served_from.display()
        );
    }
}

#[test]
fn holding_a_newer_image_beside_the_older_adds_at_most_256_kib_of_private_memory() {
    const REQUIREMENT: &str =
        "Holding A Newer Image Beside The Older Adds At Most 256 KiB Of Private Memory";
    let official = official_image().unwrap();
    let measured: Vec<_> = served_from_each_placement("hold-a-newer-image")
        .into_iter()
        .map(|served_from| {
            let memory = memory_held(&official.image, &served_from, &[]).unwrap();
            println!(
                "held served from {}: {:?} with one image, {:?} with two",
                served_from.display(),
                memory.with_one_image,
                memory.with_two_images
            );
            (served_from, memory)
        })
        .collect();
    assert_the_placements_differ(
        REQUIREMENT,
        measured.iter().map(|(_, memory)| memory.image_placement),
    );
    for (served_from, memory) in measured {
        let mapped = memory.mapped_bytes_the_second_image_adds().unwrap();
        let committed = memory.committed_bytes_the_second_image_adds().unwrap();
        assert!(
            mapped <= SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES,
            "{REQUIREMENT}: {mapped} private writable bytes mapped beside the newer image from {}",
            served_from.display()
        );
        assert!(
            committed <= SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES,
            "{REQUIREMENT}: {committed} private bytes committed beside the newer image from {}",
            served_from.display()
        );
        memory
            .adds_no_thread()
            .map_err(|failure| format!("{REQUIREMENT}: {failure:?}"))
            .unwrap();
    }
}

#[test]
fn the_second_images_readings_hold_whatever_a_per_scan_allocation_grows_by() {
    const GROWTHS_OF_A_PER_SCAN_ALLOCATION_BYTES: [u64; 8] =
        [0, 216, 432, 2_000, 8_000, 16_000, 40_000, 100_000];
    let official = official_image().unwrap();
    let served_from = scratch_directory("grow-a-per-scan-allocation").unwrap();
    for growth in GROWTHS_OF_A_PER_SCAN_ALLOCATION_BYTES {
        let memory = memory_held(
            &official.image,
            &served_from,
            &["--per-scan-allocation", &growth.to_string()],
        )
        .unwrap();
        println!("held with a per-scan allocation grown by {growth} bytes: {memory:?}");

        let mapped = memory
            .mapped_bytes_the_second_image_adds()
            .map_err(|failure| format!("growth {growth}: {failure:?}"))
            .unwrap();
        let committed = memory.committed_bytes_the_second_image_adds().unwrap();
        assert!(
            mapped <= SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES
                && committed <= SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES,
            "{mapped} private writable bytes mapped and {committed} committed beside the newer image with a per-scan allocation grown by {growth} bytes"
        );
    }
}

#[test]
fn heap_held_beside_the_newer_image_is_counted_against_the_budget() {
    const RETAINED: u64 = 2 * SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES;
    let official = official_image().unwrap();
    let served_from = scratch_directory("hold-retained-heap").unwrap();
    let retaining = memory_held(
        &official.image,
        &served_from,
        &["--retain-heap", &RETAINED.to_string()],
    )
    .unwrap();
    println!("held with retained heap: {retaining:?}");

    assert!(
        retaining.mapped_bytes_the_second_image_adds().unwrap() >= RETAINED,
        "the retained heap is counted as mapped"
    );
    assert!(
        retaining.committed_bytes_the_second_image_adds().unwrap() >= RETAINED,
        "the retained heap, written, is counted as committed"
    );
}

#[test]
fn a_thread_started_beside_the_newer_image_is_caught() {
    let official = official_image().unwrap();
    let served_from = scratch_directory("hold-a-retained-thread").unwrap();
    let retaining = memory_held(&official.image, &served_from, &["--retain-a-thread"]).unwrap();
    println!("held with a retained thread: {retaining:?}");

    assert!(
        retaining.adds_no_thread().is_err(),
        "a thread started beside the newer image is caught"
    );
    assert!(
        retaining.mapped_bytes_the_second_image_adds().unwrap()
            > SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES,
        "the retained thread's stack is counted beyond the budget"
    );
}

#[test]
fn pages_written_in_heap_reserved_before_the_first_reading_are_caught() {
    const TOUCHED: u64 = 2 * SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES;
    let official = official_image().unwrap();
    let served_from = scratch_directory("touch-reserved-heap").unwrap();
    let (touching, reservation) =
        memory_held_writing_a_reservation(&official.image, &served_from, TOUCHED).unwrap();
    println!("held with reserved heap written: {touching:?}, its own pages: {reservation:?}");

    assert!(
        touching.mapped_bytes_the_second_image_adds().unwrap()
            <= SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES,
        "writing to heap reserved before the first reading maps nothing new"
    );
    let newly_committed_pages = reservation
        .present_at_the_second_reading
        .checked_sub(reservation.present_at_the_first_reading);
    assert_eq!(
        reservation.present_at_the_second_reading, reservation.spanned_by_the_write,
        "the write leaves every page it spans present"
    );
    assert!(
        reservation.present_at_the_first_reading < reservation.spanned_by_the_write,
        "the reservation is mostly untouched before the first reading"
    );
    assert_eq!(
        (
            reservation.mapping_counted_at_the_first_reading,
            reservation.mapping_counted_at_the_second_reading
        ),
        (
            reservation.mapping_present_at_the_first_reading,
            reservation.mapping_present_at_the_second_reading
        ),
        "the counter's own figure for the reservation's mapping is exactly the pages present in it, at both readings"
    );
    assert!(
        touching.committed_bytes_the_second_image_adds().unwrap()
            >= newly_committed_pages
                .unwrap_or(u64::MAX)
                .saturating_mul(reservation.page_bytes),
        "the pages written are counted as committed"
    );
    assert!(
        touching.committed_bytes_the_second_image_adds().unwrap()
            > SECOND_IMAGE_PRIVATE_MEMORY_BUDGET_BYTES,
        "pages committed beyond the budget are caught"
    );
}

fn served_from_each_placement(name: &str) -> [acceptance::ScratchDirectory; 2] {
    [
        memory_backed_directory(name).unwrap(),
        temporary_directory(&format!("debar-{name}")).unwrap(),
    ]
}

fn assert_the_placements_differ(
    requirement: &str,
    placements: impl Iterator<Item = ImagePlacement>,
) {
    let placements: Vec<ImagePlacement> = placements.collect();
    assert!(
        placements.contains(&ImagePlacement::MappedInPlace)
            && placements.contains(&ImagePlacement::Copied),
        "{requirement}: the two folders must place the image one mapped in place and one copied, but placed it {placements:?}"
    );
}

const ONE_FILES_MEMORY: &str = "Scanning One File Holds At Most 32 MiB Of Memory";

#[test]
fn scanning_one_file_holds_at_most_32_mib_of_memory() {
    const REQUIREMENT: &str = ONE_FILES_MEMORY;
    let directory = scratch_directory("memory-per-scan").unwrap();
    let compiled = expressions_to_the_end(&directory).unwrap();
    let largest = matched_only_to_the_end(&directory, LARGEST_FILE).unwrap();
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();

    let scanning = peak_heap_bytes_to_scan(&compiled.image, &largest, &directory).unwrap();
    let not_scanning = peak_heap_bytes_to_scan(&compiled.image, &unscanned, &directory).unwrap();
    let held_for_the_scan = scanning.saturating_sub(not_scanning);

    println!("peak heap bytes held for a scan of {LARGEST_FILE} bytes: {held_for_the_scan}");
    assert!(
        held_for_the_scan <= SCAN_MEMORY_BUDGET_BYTES,
        "{REQUIREMENT}: {held_for_the_scan} bytes"
    );

    a_spilled_member_read_again_through_a_full_read_ahead_stays_within_the_budget(REQUIREMENT);
}

#[test]
fn scanning_one_file_holds_at_most_32_mib_of_memory_while_a_pdf_stream_is_retried() {
    const REQUIREMENT: &str = ONE_FILES_MEMORY;
    let directory = scratch_directory("memory-per-scan-retrying").unwrap();
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();

    let retrying = pdf_whose_second_flate_filter_retries(&directory);
    let databases = object_stream_databases(&directory);
    let scanned =
        scan_holding_produced_bytes(&databases.image, "16MiB", &retrying, &directory).unwrap();
    let nothing_scanned =
        scan_holding_produced_bytes(&databases.image, "16MiB", &unscanned, &directory).unwrap();
    let held_for_the_retry = scanned
        .peak_heap_bytes
        .saturating_sub(nothing_scanned.peak_heap_bytes);
    println!(
        "peak heap bytes held for a PDF stream retried after {RETRIED_AFTER_BYTES} bytes: {held_for_the_retry}"
    );
    let report = scanned
        .seen
        .iter()
        .find(|line| line.get("verdict").is_some())
        .unwrap();
    assert!(
        report["reported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|name| *name == format!("{}.UNOFFICIAL", script_signature(1))),
        "{REQUIREMENT}: what follows the retry is not detected: {report}"
    );
    assert!(
        held_for_the_retry <= SCAN_MEMORY_BUDGET_BYTES,
        "{REQUIREMENT}: {held_for_the_retry} bytes for a retried PDF stream"
    );

    let retrying_near_the_start = pdf_whose_second_flate_filter_retries_near_its_start(&directory);
    let scanned = scan_holding_produced_bytes(
        &databases.image,
        "16MiB",
        &retrying_near_the_start,
        &directory,
    )
    .unwrap();
    let held_for_the_retry = scanned
        .peak_heap_bytes
        .saturating_sub(nothing_scanned.peak_heap_bytes);
    println!(
        "peak heap bytes held for a PDF stream retried from its third byte after {RETRIED_NEAR_THE_START_AFTER_BYTES} bytes: {held_for_the_retry}"
    );
    assert!(
        held_for_the_retry <= SCAN_MEMORY_BUDGET_BYTES,
        "{REQUIREMENT}: {held_for_the_retry} bytes for a PDF stream retried near its start"
    );
}

#[test]
fn scanning_one_file_holds_at_most_32_mib_of_memory_while_a_signature_waits_for_the_end() {
    const REQUIREMENT: &str = ONE_FILES_MEMORY;
    let directory = scratch_directory("memory-per-scan-waiting").unwrap();
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();

    let waiting = directory.join("waiting");
    std::fs::create_dir_all(&waiting).unwrap();
    let waiting_databases = part_waiting_for_the_end_databases(&waiting);
    let waits = file_whose_part_waits_for_the_end(&waiting);
    let scanned =
        scan_holding_produced_bytes(&waiting_databases.image, "16MiB", &waits, &waiting).unwrap();
    let nothing_scanned =
        scan_holding_produced_bytes(&waiting_databases.image, "16MiB", &unscanned, &waiting)
            .unwrap();
    let held_while_waiting = scanned
        .peak_heap_bytes
        .saturating_sub(nothing_scanned.peak_heap_bytes);
    println!(
        "peak heap bytes held for a signature waiting {WAITING_FILE_BYTES} bytes for the end: {held_while_waiting}"
    );
    let report = scanned
        .seen
        .iter()
        .find(|line| line.get("verdict").is_some())
        .unwrap();
    assert!(
        report["reported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|name| *name == format!("{WAITS_FOR_THE_END}.UNOFFICIAL")),
        "{REQUIREMENT}: the signature waiting for the end is not detected: {report}"
    );
    assert!(
        held_while_waiting <= SCAN_MEMORY_BUDGET_BYTES,
        "{REQUIREMENT}: {held_while_waiting} bytes while a signature waits for the end"
    );

    waiting_far_ahead_stays_within_the_budget(
        &waiting,
        nothing_scanned.peak_heap_bytes,
        REQUIREMENT,
    );
}

struct SpilledMember {
    image: PathBuf,
    input: PathBuf,
    unscanned: PathBuf,
    directory: acceptance::ScratchDirectory,
}

fn a_bzip2_tar_member_of_22_mib(scratch: &str) -> SpilledMember {
    const ARCHIVE_FILE_TYPES: &str = "\
0:0:425a68:BZip:CL_TYPE_ANY:CL_TYPE_BZ
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
";
    let directory = scratch_directory(scratch).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("types.ftm"), ARCHIVE_FILE_TYPES.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ldb"),
        EXPRESSIONS_TO_THE_END.as_bytes(),
    )
    .unwrap();
    let compiled = compile(&databases, &directory, "read-ahead").unwrap();
    let mut member = b"MARK\n".to_vec();
    member.extend_from_slice(&BYTES_NO_TEXT_HOLDS);
    let mut line = 0u32;
    while member.len() < 22 * MEBIBYTE {
        member.extend_from_slice(format!("member line {line} of filler words\n").as_bytes());
        line = line.wrapping_add(1);
    }
    member.extend_from_slice(b"TAIL1234END\n");
    let input = directory.join("member.tar.bz2");
    write_file(
        &input,
        &bzip2_file(&tar_archive(&[Entry::file("member", &member)])),
    )
    .unwrap();
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();
    SpilledMember {
        image: compiled.image,
        input,
        unscanned,
        directory,
    }
}

fn the_member_is_detected(scanned: &ScanHoldingProducedBytes, requirement: &str) {
    let report = scanned
        .seen
        .iter()
        .find(|line| line.get("verdict").is_some())
        .unwrap();
    assert!(
        report["reported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|name| *name == "Test.Tail.UNOFFICIAL"),
        "{requirement}: the member's signature is not detected: {report}"
    );
}

fn pages_opened_from_the_spill(scanned: &ScanHoldingProducedBytes) -> u64 {
    scanned
        .seen
        .iter()
        .find_map(|line| line.get("pages-opened-from-the-spill"))
        .and_then(serde_json::Value::as_u64)
        .unwrap()
}

fn a_spilled_member_read_again_through_a_full_read_ahead_stays_within_the_budget(
    requirement: &str,
) {
    const PAGES_THE_READ_AHEAD_HOLDS: u64 = 1024;
    let member = a_bzip2_tar_member_of_22_mib("memory-per-scan-read-ahead");

    let scanned =
        scan_holding_produced_bytes(&member.image, "16MiB", &member.input, &member.directory)
            .unwrap();
    let nothing_scanned =
        scan_holding_produced_bytes(&member.image, "16MiB", &member.unscanned, &member.directory)
            .unwrap();
    let held = scanned
        .peak_heap_bytes
        .saturating_sub(nothing_scanned.peak_heap_bytes);
    println!(
        "peak heap bytes held reading a spilled member again through memory.read-ahead: {held}"
    );
    the_member_is_detected(&scanned, requirement);
    let opened = pages_opened_from_the_spill(&scanned);
    assert!(
        opened > PAGES_THE_READ_AHEAD_HOLDS,
        "{requirement}: only {opened} pages were opened from the spill, too few to fill memory.read-ahead"
    );
    assert!(
        held <= SCAN_MEMORY_BUDGET_BYTES,
        "{requirement}: {held} bytes reading a spilled member again through memory.read-ahead"
    );
}

#[test]
fn memory_read_ahead_adds_at_most_its_pages_and_their_bookkeeping_to_a_scans_memory() {
    const REQUIREMENT: &str =
        "memory.read-ahead Adds At Most Its Pages And Their Bookkeeping To A Scan's Memory";
    const LARGER_READ_AHEAD: &str = "12MiB";
    const LARGER_READ_AHEAD_BYTES: u64 = 12 * 1024 * 1024;
    const PRODUCED_BYTES_HELD: &str = "8MiB";

    the_sizing_states_the_store_beside_the_produced_bytes(REQUIREMENT);

    let member = a_bzip2_tar_member_of_22_mib("memory-read-ahead-bounded");
    let at_the_default = scan_holding_produced_bytes_reading_ahead(
        &member.image,
        PRODUCED_BYTES_HELD,
        None,
        &member.input,
        &member.directory,
    )
    .unwrap();
    let larger = scan_holding_produced_bytes_reading_ahead(
        &member.image,
        PRODUCED_BYTES_HELD,
        Some(LARGER_READ_AHEAD),
        &member.input,
        &member.directory,
    )
    .unwrap();
    let nothing_scanned = scan_holding_produced_bytes_reading_ahead(
        &member.image,
        PRODUCED_BYTES_HELD,
        Some(LARGER_READ_AHEAD),
        &member.unscanned,
        &member.directory,
    )
    .unwrap();

    the_member_is_detected(&larger, REQUIREMENT);
    let opened = pages_opened_from_the_spill(&larger);
    let pages_kept_open = LARGER_READ_AHEAD_BYTES / PAGE_BYTES;
    assert!(
        opened >= pages_kept_open,
        "{REQUIREMENT}: only {opened} pages were opened from the spill, too few to fill {LARGER_READ_AHEAD}"
    );
    let stated_growth = pages_and_bookkeeping_kept_open(LARGER_READ_AHEAD_BYTES)
        - pages_and_bookkeeping_kept_open(DEFAULT_READ_AHEAD_BYTES);
    let grown = larger
        .peak_heap_bytes
        .saturating_sub(at_the_default.peak_heap_bytes);
    let held = larger
        .peak_heap_bytes
        .saturating_sub(nothing_scanned.peak_heap_bytes);
    println!(
        "peak heap bytes added by memory.read-ahead of {LARGER_READ_AHEAD} over the default: {grown}, stated at most {stated_growth}; held in all: {held}"
    );
    assert!(
        grown <= stated_growth,
        "{REQUIREMENT}: {grown} bytes added by {LARGER_READ_AHEAD}, more than the {stated_growth} stated"
    );
    assert!(
        held <= SCAN_MEMORY_BUDGET_BYTES + stated_growth,
        "{REQUIREMENT}: {held} bytes held at memory.read-ahead {LARGER_READ_AHEAD}"
    );
}

fn the_sizing_states_the_store_beside_the_produced_bytes(requirement: &str) {
    const STATED: [&str; 4] = [
        "384.5KiB",
        "256 bytes of bookkeeping for each 4KiB page",
        "4.63MiB at the default",
        "1,088.4MiB at 1GiB",
    ];
    let described = String::from_utf8(
        acceptance::run(
            std::process::Command::new(&acceptance::release_binaries().unwrap().debar)
                .env_clear()
                .args(["settings", "--describe"]),
        )
        .unwrap(),
    )
    .unwrap();
    for setting in ["memory.read-ahead", "memory.produced-bytes"] {
        let sizing = described
            .split(&format!("# {setting}\n"))
            .nth(1)
            .and_then(|entry| entry.lines().find(|line| line.starts_with("#   sizing: ")))
            .unwrap_or_default();
        for figure in STATED {
            assert!(
                sizing.contains(figure),
                "{requirement}: the sizing of {setting} does not state {figure}: {sizing}"
            );
        }
    }
}

fn waiting_far_ahead_stays_within_the_budget(
    waiting: &Path,
    nothing_scanned_peak_heap_bytes: u64,
    requirement: &str,
) {
    let range_to_the_end = format!(
        "{WAITS_PAST_THE_BUDGET}:0:0,{BEYOND_THE_BUDGET_BYTES}:{}\n",
        lowercase_hex(DETECTED_AT_THE_END)
    );
    let section_signature = format!(
        "{IN_THE_WHOLE_SECTION};Engine:51-255,Target:1;0;SE0:{}\n",
        lowercase_hex(AT_THE_SECTION_END)
    );
    let counted_signature = format!(
        "{COUNTED_IN_THE_WHOLE_SECTION};Engine:51-255,Target:1;0>{COUNTED_MORE_THAN};SE0:{}\n",
        lowercase_hex(REPEATED_IN_THE_SECTION)
    );
    let anchors_before_a_long_gap = format!(
        "{BEFORE_A_LONG_GAP}:0:*:{}{}{}\n",
        lowercase_hex(REPEATED_ANCHOR),
        "{127}".repeat(GAPS_OF_127_BYTES),
        lowercase_hex(AFTER_THE_GAP)
    );
    for (name, databases, file, detected) in [
        (
            "a type mark repeated throughout 40 MiB",
            repeated_type_mark_databases(),
            file_repeating_a_type_mark(waiting),
            AFTER_REPEATED_TYPE_MARKS,
        ),
        (
            "marks of three kinds taken at offsets interleaved throughout 40 MiB",
            interleaved_type_mark_databases(),
            file_interleaving_type_marks(waiting),
            AFTER_REPEATED_TYPE_MARKS,
        ),
        (
            "an anchor repeated throughout 4 MiB before a long gap",
            vec![("local.ndb", anchors_before_a_long_gap)],
            file_repeating_an_anchor_before_a_long_gap(waiting),
            BEFORE_A_LONG_GAP,
        ),
        (
            "a range from the start to the end of 40 MiB",
            vec![("local.ndb", range_to_the_end)],
            file_ending_in(waiting, "range-to-the-end", PLAIN_BYTE, DETECTED_AT_THE_END),
            WAITS_PAST_THE_BUDGET,
        ),
        (
            "a subsignature placed in a whole section of 40 MiB",
            vec![
                ("types.ftm", WINDOWS_EXECUTABLE_TYPE.to_owned()),
                ("local.ldb", section_signature),
            ],
            executable_with_a_section_beyond_the_budget(
                waiting,
                "ending-in-the-subsignature",
                &[PLAIN_BYTE],
                AT_THE_SECTION_END,
            ),
            IN_THE_WHOLE_SECTION,
        ),
        (
            "a subsignature counted in a whole section of 40 MiB that repeats it",
            vec![
                ("types.ftm", WINDOWS_EXECUTABLE_TYPE.to_owned()),
                ("local.ldb", counted_signature),
            ],
            executable_with_a_section_beyond_the_budget(
                waiting,
                "repeating-the-subsignature",
                REPEATED_IN_THE_SECTION,
                &[],
            ),
            COUNTED_IN_THE_WHOLE_SECTION,
        ),
    ] {
        let directory = waiting.join(name.replace(' ', "-"));
        let image = compiled_from(&directory, &databases);
        let scanned = scan_holding_produced_bytes(&image, "16MiB", &file, &directory).unwrap();
        let held = scanned
            .peak_heap_bytes
            .saturating_sub(nothing_scanned_peak_heap_bytes);
        println!("peak heap bytes held for {name}: {held}");
        let report = verdict_of(&scanned.seen);
        assert!(
            report["reported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reported| *reported == format!("{detected}.UNOFFICIAL")),
            "{requirement}: {name}: not detected: {report}"
        );
        assert_eq!(
            report["limits"],
            serde_json::json!([]),
            "{requirement}: {name}: a limit named: {report}"
        );
        assert!(
            held <= SCAN_MEMORY_BUDGET_BYTES,
            "{requirement}: {held} bytes for {name}"
        );
    }
}

const BEFORE_A_LONG_GAP: &str = "Before.A.Long.Gap";
const REPEATED_ANCHOR: &[u8] = b"ABCD";
const AFTER_THE_GAP: &[u8] = b"Z";
const GAPS_OF_127_BYTES: usize = 80;

fn file_repeating_an_anchor_before_a_long_gap(directory: &Path) -> PathBuf {
    let mut contents: Vec<u8> = REPEATED_ANCHOR
        .iter()
        .copied()
        .cycle()
        .take(WAITING_FILE_BYTES.saturating_sub(REPEATED_ANCHOR.len()))
        .collect();
    contents.extend_from_slice(AFTER_THE_GAP);
    let path = directory.join("anchor-repeated-before-a-long-gap");
    write_file(&path, &contents).unwrap();
    path
}

const AFTER_REPEATED_TYPE_MARKS: &str = "After.Repeated.Type.Marks";
const REPEATED_TYPE_MARK: &[u8] = &[0x01, 0x4d, 0x4b, 0x02];
const REPEATED_TYPE_MARK_TYPE: &str = "\
0:0:4d41474943:File magic keeping the default types out:CL_TYPE_ANY:CL_TYPE_BINARY_DATA
1:*:014d4b02:Repeated mark:CL_TYPE_ANY:CL_TYPE_CABSFX
";
const AFTER_THE_TYPE_MARKS: &[u8] = b"MARKSEND";

fn repeated_type_mark_databases() -> Vec<(&'static str, String)> {
    vec![
        ("types.ftm", REPEATED_TYPE_MARK_TYPE.to_owned()),
        (
            "local.ndb",
            format!(
                "{AFTER_REPEATED_TYPE_MARKS}:0:*:{}\n",
                lowercase_hex(AFTER_THE_TYPE_MARKS)
            ),
        ),
    ]
}

const INTERLEAVED_TYPE_MARKS: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x4d, 0x53, 0x43, 0x46, 0x00, 0x00, 0x00, 0x00, 0x7a, 0x60, 0xea, 0x7a,
    0x7a, 0x7a, 0x7a, 0x7a, 0x7a, 0x7a, 0x00, 0x02,
];
const INTERLEAVED_TYPE_MARK_TYPES: &str = "\
0:0:4d41474943:File magic keeping the default types out:CL_TYPE_ANY:CL_TYPE_BINARY_DATA
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
1:*:4d53434600000000:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
1:*:60ea{7}0002:ARJ-SFX:CL_TYPE_ANY:CL_TYPE_ARJSFX
";

fn interleaved_type_mark_databases() -> Vec<(&'static str, String)> {
    let mut databases = repeated_type_mark_databases();
    if let Some(types) = databases.first_mut() {
        INTERLEAVED_TYPE_MARK_TYPES.clone_into(&mut types.1);
    }
    databases
}

fn file_interleaving_type_marks(directory: &Path) -> PathBuf {
    let mut contents: Vec<u8> = INTERLEAVED_TYPE_MARKS
        .iter()
        .copied()
        .cycle()
        .take(BEYOND_THE_BUDGET_BYTES.saturating_sub(AFTER_THE_TYPE_MARKS.len()))
        .collect();
    contents.extend_from_slice(AFTER_THE_TYPE_MARKS);
    let path = directory.join("type-marks-interleaved");
    write_file(&path, &contents).unwrap();
    path
}

fn file_repeating_a_type_mark(directory: &Path) -> PathBuf {
    let mut contents: Vec<u8> = BYTES_NO_TEXT_HOLDS
        .iter()
        .chain(REPEATED_TYPE_MARK.iter().cycle())
        .copied()
        .take(BEYOND_THE_BUDGET_BYTES.saturating_sub(AFTER_THE_TYPE_MARKS.len()))
        .collect();
    contents.extend_from_slice(AFTER_THE_TYPE_MARKS);
    let path = directory.join("type-mark-repeated");
    write_file(&path, &contents).unwrap();
    path
}

const BEYOND_THE_BUDGET_BYTES: usize = 40 * MEBIBYTE;
const WAITS_PAST_THE_BUDGET: &str = "Waits.Past.The.Budget";
const IN_THE_WHOLE_SECTION: &str = "In.The.Whole.Section";
const AT_THE_SECTION_END: &[u8] = b"SECTIONEND";
const COUNTED_IN_THE_WHOLE_SECTION: &str = "Counted.In.The.Whole.Section";
const COUNTED_MORE_THAN: u32 = 5;
const REPEATED_IN_THE_SECTION: &[u8] = &[0x31, 0x04, 0x24];
const PLAIN_BYTE: u8 = 0;
const WINDOWS_EXECUTABLE_TYPE: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const SECTION_STARTS_AT: usize = 0x400;

fn compiled_from(directory: &Path, databases: &[(&str, String)]) -> PathBuf {
    let signatures = directory.join("databases");
    std::fs::create_dir_all(&signatures).unwrap();
    for (name, contents) in databases {
        write_file(&signatures.join(name), contents.as_bytes()).unwrap();
    }
    compile(&signatures, directory, "far-ahead").unwrap().image
}

fn verdict_of(seen: &[serde_json::Value]) -> &serde_json::Value {
    seen.iter()
        .find(|line| line.get("verdict").is_some())
        .unwrap()
}

fn executable_with_a_section_beyond_the_budget(
    directory: &Path,
    name: &str,
    repeated: &[u8],
    ending: &[u8],
) -> PathBuf {
    let section_bytes = u32::try_from(BEYOND_THE_BUDGET_BYTES).unwrap();
    let executable = WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: u32::try_from(SECTION_STARTS_AT).unwrap(),
        sections: vec![WindowsSection {
            virtual_address: 0x1000,
            virtual_size: section_bytes,
            raw_pointer: u32::try_from(SECTION_STARTS_AT).unwrap(),
            raw_size: section_bytes,
        }],
        length: SECTION_STARTS_AT.saturating_add(BEYOND_THE_BUDGET_BYTES),
    };
    let mut contents = executable.bytes();
    let section_end = contents.len();
    if let Some(section) = contents.get_mut(SECTION_STARTS_AT..section_end) {
        for (byte, filler) in section.iter_mut().zip(repeated.iter().cycle()) {
            *byte = *filler;
        }
    }
    if let Some(end) = contents.get_mut(section_end.saturating_sub(ending.len())..section_end) {
        end.copy_from_slice(ending);
    }
    let path = directory.join(name);
    write_file(&path, &contents).unwrap();
    path
}

fn file_ending_in(directory: &Path, name: &str, filler: u8, ending: &[u8]) -> PathBuf {
    let mut contents = vec![filler; BEYOND_THE_BUDGET_BYTES.saturating_sub(ending.len())];
    contents.extend_from_slice(ending);
    let path = directory.join(name);
    write_file(&path, &contents).unwrap();
    path
}

const WAITING_FILE_BYTES: usize = 4 * MEBIBYTE;
const WAITS_FOR_THE_END: &str = "Waits.For.The.End";
const ANCHOR_AT_EVERY_BYTE: u8 = b'A';
const DETECTED_AT_THE_END: &[u8] = b"AxB";

fn part_waiting_for_the_end_databases(directory: &Path) -> CompiledImage {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    let signatures = format!(
        "{WAITS_FOR_THE_END}:0:0,{WAITING_FILE_BYTES}:{}\nAnchor.At.Every.Byte:0:*:41414141??ff\n",
        lowercase_hex(DETECTED_AT_THE_END)
    );
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    compile(&databases, directory, "waiting").unwrap()
}

fn file_whose_part_waits_for_the_end(directory: &Path) -> PathBuf {
    let mut contents =
        vec![ANCHOR_AT_EVERY_BYTE; WAITING_FILE_BYTES.saturating_sub(DETECTED_AT_THE_END.len())];
    contents.extend_from_slice(DETECTED_AT_THE_END);
    let path = directory.join("waits-for-the-end");
    write_file(&path, &contents).unwrap();
    path
}

const RETRIED_AFTER_BYTES: usize = 15 * MEBIBYTE;
const RETRIED_NEAR_THE_START_AFTER_BYTES: usize = 16 * MEBIBYTE - 64 * 1024;
const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];

fn zlib_of(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn pdf_whose_second_flate_filter_retries(directory: &Path) -> PathBuf {
    let mut retried = vec![0x78, 0x9c];
    while retried.len() < RETRIED_AFTER_BYTES {
        retried.extend_from_slice(EMPTY_STORED_BLOCK);
    }
    retried.push(b'\r');
    retried.extend_from_slice(&zlib_of(
        format!("var x = '{}';", script_body(1)).as_bytes(),
    ));
    pdf_of_a_stream_flated_twice(directory, "retried-stream.pdf", &retried)
}

fn pdf_whose_second_flate_filter_retries_near_its_start(directory: &Path) -> PathBuf {
    const HEADER_WHOSE_SECOND_BYTE_ENDS_A_LINE: &[u8] = &[0x48, 0x0d];
    const LAST_EMPTY_STORED_BLOCK: &[u8] = &[1, 0, 0, 0xff, 0xff];
    const CHECKSUM_OF_NOTHING: &[u8] = &[0, 0, 0, 1];
    let mut retried = HEADER_WHOSE_SECOND_BYTE_ENDS_A_LINE.to_vec();
    while retried.len() < RETRIED_NEAR_THE_START_AFTER_BYTES {
        retried.extend_from_slice(EMPTY_STORED_BLOCK);
    }
    retried.extend_from_slice(LAST_EMPTY_STORED_BLOCK);
    retried.extend_from_slice(CHECKSUM_OF_NOTHING);
    pdf_of_a_stream_flated_twice(directory, "retried-near-the-start.pdf", &retried)
}

fn pdf_of_a_stream_flated_twice(directory: &Path, name: &str, inner: &[u8]) -> PathBuf {
    let data = zlib_of(inner);
    let mut document = format!(
        "%PDF-1.4\n1 0 obj\n<< /Filter [/FlateDecode /FlateDecode] /Length {} >>\nstream\n",
        data.len()
    )
    .into_bytes();
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    let path = directory.join(name);
    write_file(&path, &document).unwrap();
    path
}

fn object_stream_databases(directory: &Path) -> CompiledImage {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        b"0:0:526172211a07:RAR:CL_TYPE_ANY:CL_TYPE_RAR\n0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF\n",
    )
    .unwrap();
    let mut signatures = String::new();
    for stream in 1..=MANY_OBJECT_STREAMS {
        writeln!(
            signatures,
            "{}:0:*:{}",
            script_signature(stream),
            lowercase_hex(script_body(stream).as_bytes())
        )
        .unwrap();
    }
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    compile(&databases, directory, "object-streams").unwrap()
}

fn script_body(stream: usize) -> String {
    format!("SCRIPT{stream:02}INANOBJECTSTREAM")
}

fn script_signature(stream: usize) -> String {
    format!("Test.Script{stream:02}")
}

fn pdf_of_object_streams(directory: &Path, streams: usize) -> PathBuf {
    let mut document = b"%PDF-1.5\n".to_vec();
    for stream in 1..=streams {
        let header = format!("{} 0 ", stream.saturating_add(1000));
        let mut decoded = header.clone().into_bytes();
        decoded.extend_from_slice(
            format!(
                "<< /S /JavaScript /JS (var x = '{}';) >>",
                script_body(stream)
            )
            .as_bytes(),
        );
        decoded.resize(OBJECT_STREAM_BYTES, b' ');
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&decoded).unwrap();
        let data = encoder.finish().unwrap();
        document.extend_from_slice(
            format!(
                "{stream} 0 obj\n<< /Type/ObjStm /N 1 /First {} /Filter /FlateDecode /Length {}>>\nstream\n",
                header.len(),
                data.len()
            )
            .as_bytes(),
        );
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\n");
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    let path = directory.join(format!("{streams}-object-streams.pdf"));
    write_file(&path, &document).unwrap();
    path
}

const BYTE_STORE_WORKING_BYTES: usize = 4 * MEBIBYTE + 393_728 + 1024 * 256;

#[test]
fn a_pdfs_object_streams_are_kept_in_the_byte_store() {
    const REQUIREMENT: &str = "A PDF's Object Streams Are Kept In The Byte Store";
    let directory = scratch_directory("object-streams-held").unwrap();
    let compiled = object_stream_databases(&directory);
    let none = pdf_of_object_streams(&directory, 0);
    let few = pdf_of_object_streams(&directory, FEW_OBJECT_STREAMS);
    let many = pdf_of_object_streams(&directory, MANY_OBJECT_STREAMS);
    let scan = |held: &str, input: &Path| {
        scan_holding_produced_bytes(&compiled.image, held, input, &directory).unwrap()
    };

    let without_streams = scan("2MiB", &none);
    let after_few = scan("2MiB", &few);
    let after_many = scan("2MiB", &many);
    let after_many_unbounded = scan("unbounded", &many);

    let held_beyond_no_streams = after_many
        .peak_heap_bytes
        .saturating_sub(without_streams.peak_heap_bytes);
    let held_for_many = after_many
        .peak_heap_bytes
        .saturating_sub(after_few.peak_heap_bytes);
    let held_for_many_unbounded = after_many_unbounded
        .peak_heap_bytes
        .saturating_sub(after_few.peak_heap_bytes);
    println!(
        "peak heap bytes for {MANY_OBJECT_STREAMS} object streams beyond a PDF of none: {held_beyond_no_streams} at 2 MiB; beyond {FEW_OBJECT_STREAMS} of them: {held_for_many} at 2 MiB, {held_for_many_unbounded} unbounded"
    );
    for (held, scanned) in [("2MiB", &after_many), ("unbounded", &after_many_unbounded)] {
        let report = scanned
            .seen
            .iter()
            .find(|line| line.get("verdict").is_some())
            .unwrap();
        for stream in 1..=MANY_OBJECT_STREAMS {
            assert!(
                report["reported"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|name| *name == format!("{}.UNOFFICIAL", script_signature(stream))),
                "{REQUIREMENT}: the script of object stream {stream} is not detected at {held}: {report}"
            );
        }
    }
    assert!(
        held_beyond_no_streams
            < u64::try_from(4 * MEBIBYTE + MEBIBYTE / 4 + BYTE_STORE_WORKING_BYTES).unwrap(),
        "{REQUIREMENT}: {held_beyond_no_streams} bytes beyond a PDF of no object streams"
    );
    assert!(
        held_for_many < u64::try_from(MEBIBYTE + BYTE_STORE_WORKING_BYTES).unwrap(),
        "{REQUIREMENT}: {held_for_many} bytes beyond {FEW_OBJECT_STREAMS} object streams"
    );
    assert!(
        held_for_many_unbounded > u64::try_from(32 * MEBIBYTE).unwrap(),
        "{REQUIREMENT}: {held_for_many_unbounded} bytes without a bound"
    );
}

#[test]
fn what_a_signature_sees_does_not_depend_on_how_many_produced_bytes_are_held() {
    const REQUIREMENT: &str =
        "What A Signature Sees Does Not Depend On How Many Produced Bytes Are Held";
    let official = official_image().unwrap();
    let directory = scratch_directory("produced-bytes-held").unwrap();
    let corpus = produced_bytes_corpus(&directory).unwrap();

    let mut failures = Vec::new();
    for file in &corpus {
        let unbounded = seen_by_signatures(&official.image, &file.path, UNBOUNDED).unwrap();
        let none_held = seen_by_signatures(&official.image, &file.path, NONE_HELD).unwrap();
        let name = file.path.display();
        if let Some(length) = file.part_matched_whole {
            for (held, lines) in [(UNBOUNDED, &unbounded), (NONE_HELD, &none_held)] {
                if !hands_matching_a_part_whole(lines, length) {
                    failures.push(format!(
                        "{name}: holding {held}, the scan does not complete with a part of {length} bytes handed to matching whole"
                    ));
                }
            }
        }
        match file.known_difference {
            None => {
                if let Some(difference) = first_difference(&unbounded, &none_held) {
                    failures.push(format!("{name}: {difference}"));
                }
            }
            Some(known) => match known.shows_in(&unbounded, &none_held) {
                Ok(()) => println!(
                    "{name}: expected failure until {}, {}",
                    known.issue(),
                    known.explanation()
                ),
                Err(otherwise) => failures.push(format!(
                    "{name} no longer shows only its expected failure ({}, {}): {otherwise}. If it is now seen alike, {}",
                    known.explanation(),
                    known.issue(),
                    known.once_seen_alike()
                )),
            },
        }
    }

    let past_the_held_room = a_member_decoded_past_the_held_room(&directory).unwrap();
    let scan_time =
        shortest_scan_time_seen_whole(&official.image, &past_the_held_room, UNBOUNDED).unwrap();
    let held_within =
        seen_by_signatures_within(&official.image, &past_the_held_room, UNBOUNDED, scan_time)
            .unwrap();
    let spilled_within =
        seen_by_signatures_within(&official.image, &past_the_held_room, NONE_HELD, scan_time)
            .unwrap();
    if !ended_complete(&held_within) {
        failures.push(format!(
            "{} within {scan_time} ms, holding {UNBOUNDED}, does not complete: {:?}",
            past_the_held_room.display(),
            held_within.last()
        ));
    }
    let compared = if ended_complete(&spilled_within) {
        first_difference(&held_within, &spilled_within).map_or(Ok(()), Err)
    } else {
        stopped_sooner_after_spilling(&held_within, &spilled_within)
    };
    if let Err(difference) = compared {
        failures.push(format!(
            "{} within {scan_time} ms, the shortest scan time it is seen whole in holding produced bytes without bound, holding none neither completes seen alike nor spills and stops sooner on the scan time, seen alike up to the stop: {difference}",
            past_the_held_room.display()
        ));
    }

    let signed = RootTrustedExecutable::written_into(&directory.join("root-trusted")).unwrap();
    let trusted = signed.scanned_holding(UNBOUNDED).unwrap();
    let trusted_holding_none = signed.scanned_holding(NONE_HELD).unwrap();
    for scanned in [&trusted, &trusted_holding_none] {
        if scanned["verdict"] != "clean"
            || scanned["detections"]
                .as_array()
                .is_none_or(|found| !found.is_empty())
            || scanned["findings"]
                .as_array()
                .is_none_or(|found| !found.is_empty())
            || scanned.get("error").is_some()
        {
            failures.push(format!(
                "a signed executable is not trusted alike holding {UNBOUNDED} and {NONE_HELD}: {trusted} and {trusted_holding_none}"
            ));
            break;
        }
    }

    println!(
        "{} files scanned holding produced bytes without bound and holding none",
        corpus.len()
    );
    assert!(
        failures.is_empty(),
        "{REQUIREMENT}:\n{}",
        failures.join("\n")
    );
}

const SETTINGS_AT_THE_LEAST: [(&str, &str); 17] = [
    SPILL_SPACE_WHATEVER_THE_DISK_HOLDS,
    ("memory.matching-state", "1MiB"),
    ("memory.produced-bytes", "0B"),
    ("memory.read-ahead", "4MiB"),
    ("memory.whole-object-bytes", "0B"),
    ("memory.waiting-candidates", "0"),
    ("memory.type-finds", "0"),
    ("memory.results", "0B"),
    ("memory.second-pass-programs", "0"),
    ("limits.regular-expression-stack", "1"),
    ("memory.decoder", "0B"),
    ("memory.container-reading", "0B"),
    ("memory.certificate-trust", "0B"),
    ("memory.program-state", "0B"),
    ("memory.picture-or-script", "0B"),
    ("memory.extra-content", "0B"),
    ("limits.program-buffers", "0B"),
];

const SPILL_SPACE_WHATEVER_THE_DISK_HOLDS: (&str, &str) = ("spill.space", "1GiB");

const SETTINGS_RAISED: [(&str, &str); 9] = [
    SPILL_SPACE_WHATEVER_THE_DISK_HOLDS,
    ("memory.produced-bytes", "64MiB"),
    ("memory.read-ahead", "16MiB"),
    ("memory.whole-object-bytes", "64MiB"),
    ("memory.waiting-candidates", "1000000"),
    ("memory.decoder", "256MiB"),
    ("memory.container-reading", "128MiB"),
    ("memory.extra-content", "64MiB"),
    ("memory.results", "64MiB"),
];

struct MeasuredFile {
    name: &'static str,
    image: PathBuf,
    input: PathBuf,
    unscanned: PathBuf,
    directory: std::sync::Arc<acceptance::ScratchDirectory>,
}

fn computed_peak(settings: &[(&str, &str)], requirement: &str) -> u64 {
    let effective = debar::EffectiveSettings::from_given(&debar::GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: settings
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    })
    .unwrap();
    let bounded = match effective.one_scans_peak_memory() {
        debar::PeakMemory::Bounded(bytes) => Some(bytes),
        debar::PeakMemory::Unbounded => None,
    };
    assert!(
        bounded.is_some(),
        "{requirement}: {settings:?} give no bounded peak"
    );
    bounded.unwrap()
}

fn measured_peak(file: &MeasuredFile, settings: &[(&str, &str)], peak: u64) -> u64 {
    let arguments: Vec<String> = settings
        .iter()
        .map(|(name, value)| format!("--{name}={value}"))
        .chain(std::iter::once(format!("--memory.budget={peak}B")))
        .collect();
    let scanning =
        native_scan_under_massif(&file.image, &arguments, &file.input, &file.directory).unwrap();
    let not_scanning =
        native_scan_under_massif(&file.image, &arguments, &file.unscanned, &file.directory)
            .unwrap();
    scanning
        .peak_heap_bytes
        .saturating_sub(not_scanning.peak_heap_bytes)
}

fn files_measured_against_their_peak() -> Vec<MeasuredFile> {
    let member = a_bzip2_tar_member_of_22_mib("peak-from-settings-bzip2");
    let nested_input = member.directory.join("member.tar.bz2.bz2");
    write_file(
        &nested_input,
        &bzip2_file(&std::fs::read(&member.input).unwrap()),
    )
    .unwrap();
    let pdf_directory = scratch_directory("peak-from-settings-pdf").unwrap();
    let pdf_image = object_stream_databases(&pdf_directory).image;
    let retrying = pdf_whose_second_flate_filter_retries(&pdf_directory);
    let waiting_directory = scratch_directory("peak-from-settings-waiting").unwrap();
    let waiting_image = part_waiting_for_the_end_databases(&waiting_directory).image;
    let waits = file_whose_part_waits_for_the_end(&waiting_directory);
    let member_directory = std::sync::Arc::new(member.directory);
    let unscanned_beside = |directory: &Path| {
        let unscanned = directory.join("unscanned");
        write_file(&unscanned, b"MARK").unwrap();
        unscanned
    };
    vec![
        MeasuredFile {
            name: "a bzip2 file holding a tar member of 22 MiB",
            image: member.image.clone(),
            input: member.input.clone(),
            unscanned: member.unscanned.clone(),
            directory: member_directory.clone(),
        },
        MeasuredFile {
            name: "that file compressed with bzip2 again",
            image: member.image,
            input: nested_input,
            unscanned: member.unscanned,
            directory: member_directory,
        },
        MeasuredFile {
            name: "a PDF stream whose second Flate filter retries after 15 MiB",
            image: pdf_image,
            input: retrying,
            unscanned: unscanned_beside(&pdf_directory),
            directory: std::sync::Arc::new(pdf_directory),
        },
        MeasuredFile {
            name: "a file of 4 MiB in which a signature waits for its end",
            image: waiting_image,
            input: waits,
            unscanned: unscanned_beside(&waiting_directory),
            directory: std::sync::Arc::new(waiting_directory),
        },
    ]
}

const PEAK_AT_THE_DEFAULTS: u64 = 842_193_984;
const WORST_CASE_SPILL_AT_THE_DEFAULTS: &str = "4193845248B";
const BUDGET_AT_AUTO_IN_ONE_GIBIBYTE: u64 = 880_803_840;

#[test]
fn one_scans_peak_memory_at_the_default_settings_is_at_most_its_stated_figure() {
    const REQUIREMENT: &str =
        "One Scan's Peak Memory At The Default Settings Is At Most 842,193,984 Bytes";
    let peak = computed_peak(
        &[("spill.space", WORST_CASE_SPILL_AT_THE_DEFAULTS)],
        REQUIREMENT,
    );
    assert!(
        peak <= PEAK_AT_THE_DEFAULTS,
        "{REQUIREMENT}: the defaults give a peak of {peak} bytes"
    );
    assert!(
        peak <= BUDGET_AT_AUTO_IN_ONE_GIBIBYTE,
        "{REQUIREMENT}: a function of 1 GiB does not hold it"
    );
}

const CONTAINER_READING_OF_THE_DOCUMENTS: &str = "2MiB";
const FIXED_STATE_AND_CONTAINER_READING_OF_THE_DOCUMENTS: u64 = (8 + 2) << 20;

fn at_the_least_but_container_reading() -> Vec<(&'static str, &'static str)> {
    SETTINGS_AT_THE_LEAST
        .iter()
        .copied()
        .filter(|(name, _)| *name != "memory.container-reading")
        .chain([(
            "memory.container-reading",
            CONTAINER_READING_OF_THE_DOCUMENTS,
        )])
        .collect()
}

fn peaks_passed(
    profile: &str,
    given: &[(&str, &str)],
    files: &[MeasuredFile],
    requirement: &str,
) -> Vec<String> {
    let peak = computed_peak(given, requirement);
    peaks_past(peak, profile, given, files, peak)
}

fn peaks_past(
    peak: u64,
    profile: &str,
    given: &[(&str, &str)],
    files: &[MeasuredFile],
    computed: u64,
) -> Vec<String> {
    let mut passed = Vec::new();
    for file in files {
        let measured = measured_peak(file, given, computed);
        println!(
            "{profile}, {}: measured {measured} bytes of peak heap, of at most {peak}",
            file.name
        );
        if measured > peak {
            passed.push(format!(
                "{profile}, {}: {measured} bytes measured, more than {peak}",
                file.name
            ));
        }
    }
    passed
}

const ONE_SCANS_PEAK_HEAP: &str = "One Scan's Peak Heap Never Passes The Peak Its Settings Give";

fn documents_and_mail_measured_against_their_peak() -> Vec<MeasuredFile> {
    let mut documents = documents_measured_against_their_peak();
    documents.push(mail_looked_up_in_many_address_expressions());
    documents
}

fn no_file_passes_the_peak_of(profile: &str, settings: &[(&str, &str)]) {
    let holding_their_matching_state: Vec<(&str, &str)> = settings
        .iter()
        .copied()
        .filter(|(name, _)| *name != "memory.matching-state")
        .chain([(
            "memory.matching-state",
            MATCHING_STATE_OF_THE_HELD_POSITIONS,
        )])
        .collect();
    let passed_the_peak: Vec<String> = [
        (settings, files_measured_against_their_peak()),
        (settings, worst_cases_measured_against_their_peak()),
        (settings, documents_and_mail_measured_against_their_peak()),
        (
            &holding_their_matching_state[..],
            held_positions_measured_against_their_peak(),
        ),
    ]
    .into_iter()
    .flat_map(|(given, files)| peaks_passed(profile, given, &files, ONE_SCANS_PEAK_HEAP))
    .collect();
    assert!(
        passed_the_peak.is_empty(),
        "{ONE_SCANS_PEAK_HEAP}: {passed_the_peak:#?}"
    );
}

#[test]
fn one_scans_peak_heap_never_passes_the_peak_the_defaults_give() {
    no_file_passes_the_peak_of("the defaults", &[SPILL_SPACE_WHATEVER_THE_DISK_HOLDS]);
}

#[test]
fn one_scans_peak_heap_never_passes_the_peak_every_setting_at_the_least_gives() {
    no_file_passes_the_peak_of("every setting at the least", &SETTINGS_AT_THE_LEAST);
}

#[test]
fn one_scans_peak_heap_never_passes_the_peak_settings_raised_give() {
    no_file_passes_the_peak_of("settings raised", &SETTINGS_RAISED);
}

#[test]
fn one_scans_peak_heap_never_passes_the_peak_its_settings_give() {
    const REQUIREMENT: &str = ONE_SCANS_PEAK_HEAP;
    matching_and_a_picture_or_a_script_never_hold_memory_together(REQUIREMENT);
    objects_opened_in_each_other_keep_each_find_in_its_place(REQUIREMENT);
    objects_scanned_again_in_each_other_share_the_finds_past_the_count(REQUIREMENT);
    for unbounded in [
        "memory.produced-bytes",
        "memory.waiting-candidates",
        "memory.picture-or-script",
        "memory.matching-state",
    ] {
        let effective = debar::EffectiveSettings::from_given(&debar::GivenSettings {
            settings_file: None,
            environment: Vec::new(),
            command_line: vec![(unbounded.to_owned(), "unbounded".to_owned())],
        })
        .unwrap();
        assert_eq!(
            effective.one_scans_peak_memory(),
            debar::PeakMemory::Unbounded,
            "{REQUIREMENT}: {unbounded} unbounded"
        );
    }
    let given = at_the_least_but_container_reading();
    let passed_the_peak = peaks_past(
        FIXED_STATE_AND_CONTAINER_READING_OF_THE_DOCUMENTS,
        "every setting but memory.container-reading at the least",
        &given,
        &documents_and_mail_measured_against_their_peak(),
        computed_peak(&given, REQUIREMENT),
    );
    assert!(
        passed_the_peak.is_empty(),
        "{REQUIREMENT}: {passed_the_peak:#?}"
    );
    what_every_match_lists_is_held_within_its_setting(REQUIREMENT);
    matching_state_is_held_once_per_scan(REQUIREMENT);
    a_level_holds_no_more_than_its_place(REQUIREMENT);
}

const LEAST_HELD_BY_EITHER_ALONE: u64 = 24 << 20;
const MOST_HELD_BESIDE_THE_LARGER: u64 = 6 << 20;

fn matching_and_a_picture_or_a_script_never_hold_memory_together(requirement: &str) {
    let directory = scratch_directory("peak-from-settings-two-states").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    for (name, contents) in [
        (
            "types.ftm",
            "0:0:89504e47:PNG:CL_TYPE_ANY:CL_TYPE_PNG\n0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n1:*:3c68746d6c3e:HTML:CL_TYPE_ANY:CL_TYPE_HTML\n".to_owned(),
        ),
        ("armed.ndb", signatures_each_arming_a_part()),
        (
            "picture.ldb",
            "Any.Picture;Engine:150-255,Target:5;0;fuzzy_img#af2ad01ed42993c7\n".to_owned(),
        ),
    ] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let image = compile(&databases, &directory, "two-states").unwrap().image;
    let given = [
        SPILL_SPACE_WHATEVER_THE_DISK_HOLDS,
        ("memory.matching-state", "256MiB"),
        ("memory.picture-or-script", "128MiB"),
    ];
    let computed = computed_peak(&given, requirement);
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();
    let directory = std::sync::Arc::new(directory);
    let measured = |name: &'static str, contents: &[u8]| {
        let input = directory.join("input");
        write_file(&input, contents).unwrap();
        let file = MeasuredFile {
            name,
            image: image.clone(),
            input,
            unscanned: unscanned.clone(),
            directory: directory.clone(),
        };
        let bytes = measured_peak(&file, &given, computed);
        println!("{name}: measured {bytes} bytes of peak heap, of at most {computed}");
        assert!(
            bytes <= computed,
            "{requirement}: {name} took {bytes} bytes, more than {computed}"
        );
        bytes
    };
    let arming = bytes_arming_every_part();
    let armed_alone = measured(
        "a file arming 200,000 parts",
        &[b"\x00\x01", &arming[..]].concat(),
    );
    let picture_alone = measured("a picture decoded whole", &picture_decoded_whole(b""));
    let script_alone = measured("a web page of a large script", &page_of_a_large_script(b""));
    let armed_picture = picture_decoded_whole(&arming);
    let armed_page = page_of_a_large_script(&arming);
    for (larger, name, contents) in [
        (
            picture_alone,
            "that picture, itself arming the 200,000 parts",
            armed_picture.clone(),
        ),
        (
            picture_alone,
            "that picture in a ZIP arming them",
            archive_arming_every_part_around(&armed_picture),
        ),
        (
            picture_alone,
            "that picture in a ZIP ending a file that arms them",
            file_arming_every_part_before_an_archive_of(&armed_picture),
        ),
        (
            script_alone,
            "that page, itself arming the 200,000 parts",
            armed_page.clone(),
        ),
        (
            script_alone,
            "that page in a ZIP arming them",
            archive_arming_every_part_around(&armed_page),
        ),
        (
            script_alone,
            "that page in a ZIP ending a file that arms them",
            file_arming_every_part_before_an_archive_of(&armed_page),
        ),
    ] {
        let together = measured(name, &contents);
        assert!(
            armed_alone.min(larger) >= LEAST_HELD_BY_EITHER_ALONE,
            "{requirement}: {name}: {armed_alone} and {larger} bytes alone are too few to show whether they are held together"
        );
        assert!(
            together
                <= armed_alone
                    .max(larger)
                    .saturating_add(MOST_HELD_BESIDE_THE_LARGER),
            "{requirement}: {name} took {together} bytes, where matching alone took {armed_alone} and the decoding or normalising alone {larger}"
        );
    }
}

const FIND_HELD_WHILE_MATCHED_BYTES: u64 = 96;
const FIND_KEPT_BYTES: u64 = 24;
const FIND_ACTED_ON_BYTES: u64 = 104;
const OBJECTS_IN_EACH_OTHER: u64 = 4;
const FINDS_IN_EACH: usize = 9_000;
const ENOUGH_OBJECTS_FOR_EVERY_FIND: (&str, &str) = ("limits.objects", "100000");
const FINDS_PAST_THE_COUNT: u64 = 20_000;

fn found_in_each_other(finds: &[u8]) -> Vec<u8> {
    (0..OBJECTS_IN_EACH_OTHER).fold(b"\x00\x01innermost".to_vec(), |inner, _| {
        [
            b"\x00\x01RESCANNED ".as_slice(),
            &finds.repeat(FINDS_IN_EACH),
            &zip_archive(&[Member::stored("inner", &inner)]),
        ]
        .concat()
    })
}

fn finds_databases(directory: &Path, signatures: &str) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        b"0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n1:*:4d53434600000000:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX\n1:*:526172211a0700:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX\n1:*:377abcaf271c:7Zip-SFX:CL_TYPE_ANY:CL_TYPE_7ZSFX\n",
    )
    .unwrap();
    write_file(&databases.join("again.ldb"), signatures.as_bytes()).unwrap();
    compile(&databases, directory, "finds").unwrap().image
}

fn peak_heap_holding_finds(
    image: &Path,
    given: &[(&str, &str)],
    contents: &[u8],
    into: &Path,
) -> u64 {
    let input = into.join("input");
    write_file(&input, contents).unwrap();
    let arguments: Vec<String> = given
        .iter()
        .map(|(name, value)| format!("--{name}={value}"))
        .collect();
    native_scan_under_massif(image, &arguments, &input, into)
        .unwrap()
        .peak_heap_bytes
}

fn objects_opened_in_each_other_keep_each_find_in_its_place(requirement: &str) {
    let directory = scratch_directory("peak-from-settings-finds-opened").unwrap();
    let image = finds_databases(
        &directory,
        "Unmatched;Engine:51-255,Target:0;0;4e4f5448494e47\n",
    );
    let whole_archive = zip_archive(&[Member::stored("m", b"a member")]);
    let central_directory = whole_archive
        .windows(4)
        .position(|bytes| bytes == b"PK\x01\x02")
        .unwrap();
    let member = whole_archive.get(..central_directory).unwrap();
    let peak = |finds: &[u8]| {
        peak_heap_holding_finds(
            &image,
            &[ENOUGH_OBJECTS_FOR_EVERY_FIND],
            &found_in_each_other(finds),
            &directory,
        )
    };
    let held = peak(member).saturating_sub(peak(&vec![0; member.len()]));
    let finds_in_every_object = (1..=OBJECTS_IN_EACH_OTHER)
        .sum::<u64>()
        .saturating_mul(u64::try_from(FINDS_IN_EACH).unwrap());
    let most = finds_in_every_object.saturating_mul(FIND_ACTED_ON_BYTES);
    println!(
        "{OBJECTS_IN_EACH_OTHER} files in each other, {finds_in_every_object} finds of ZIP members opened in them: {held} bytes of peak heap, of at most {most}"
    );
    assert!(
        held <= most,
        "{requirement}: {finds_in_every_object} finds took {held} bytes"
    );
}

fn objects_scanned_again_in_each_other_share_the_finds_past_the_count(requirement: &str) {
    let directory = scratch_directory("peak-from-settings-finds-past-the-count").unwrap();
    let image = finds_databases(
        &directory,
        "Scanned.Again;Engine:51-255,Target:0,HandlerType:CL_TYPE_ZIP;0;52455343414e4e4544\n",
    );
    let object = found_in_each_other(
        b"PK\x03\x04\xff\xff\xff\xffxxMSCF\0\0\0\0Rar!\x1a\x07\x007z\xbc\xaf\x27\x1c",
    );
    let peak = |type_finds: u64| {
        peak_heap_holding_finds(
            &image,
            &[
                ENOUGH_OBJECTS_FOR_EVERY_FIND,
                ("memory.type-finds", &type_finds.to_string()),
            ],
            &object,
            &directory,
        )
    };
    let held = peak(FINDS_PAST_THE_COUNT).saturating_sub(peak(0));
    let most = FINDS_PAST_THE_COUNT * (FIND_HELD_WHILE_MATCHED_BYTES + FIND_KEPT_BYTES);
    println!(
        "{OBJECTS_IN_EACH_OTHER} files in each other, each scanned again, with memory.type-finds at {FINDS_PAST_THE_COUNT}: {held} bytes of peak heap more than at 0, of at most {most}"
    );
    assert!(
        held <= most,
        "{requirement}: {FINDS_PAST_THE_COUNT} finds past the count took {held} bytes"
    );
}

const SIGNATURES_MATCHED_THROUGHOUT: usize = 20_000;
const FILES_MATCHED_THROUGHOUT: usize = 4_000;
const DETECTED_IN_EACH_FILE: usize = 200;
const FILES_RESCANNED_IN_EACH_OTHER: usize = 8;
const FIXED_STATE_RESULTS_AND_MATCHING_STATE: u64 = (8 + 2 + 8) << 20;

fn body_of(family: &str, number: usize) -> String {
    format!("{family}{number:05}")
}

fn tar_detected_throughout(family: &str) -> Vec<u8> {
    let mut numbers = (0..SIGNATURES_MATCHED_THROUGHOUT).cycle();
    let files: Vec<(String, String)> = (0..FILES_MATCHED_THROUGHOUT)
        .map(|file| {
            let contents = numbers
                .by_ref()
                .take(DETECTED_IN_EACH_FILE)
                .map(|number| body_of(family, number))
                .collect();
            (format!("file-{file}"), contents)
        })
        .collect();
    let entries: Vec<Entry> = files
        .iter()
        .map(|(name, contents)| Entry::file(name, contents.as_bytes()))
        .collect();
    tar_archive(&entries)
}

fn every_match_databases(directory: &Path) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    let detecting = |family: &str| {
        let mut signatures = String::new();
        for number in 0..SIGNATURES_MATCHED_THROUGHOUT {
            writeln!(
                signatures,
                "Every.Match.{family}-{number}:0:*:{}",
                lowercase_hex(body_of(family, number).as_bytes())
            )
            .unwrap();
        }
        signatures
    };
    let mut rescanning = String::new();
    for number in 0..SIGNATURES_MATCHED_THROUGHOUT {
        writeln!(
            rescanning,
            "Every.Rescan.{number};Engine:51-255,Target:0,HandlerType:CL_TYPE_ZIP;0;{}",
            lowercase_hex(b"RESCANNED")
        )
        .unwrap();
    }
    for (name, contents) in [
        (
            "types.ftm",
            "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n0:257:7573746172:TAR:CL_TYPE_ANY:CL_TYPE_POSIX_TAR\n".to_owned(),
        ),
        ("strong.ndb", detecting("STRONG")),
        ("unwanted.ndu", detecting("UNWANTED")),
        ("rescanning.ldb", rescanning),
    ] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    compile(&databases, directory, "every-match").unwrap().image
}

fn what_every_match_lists_is_held_within_its_setting(requirement: &str) {
    let directory = scratch_directory("peak-from-settings-every-match").unwrap();
    let image = every_match_databases(&directory);
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();
    let directory = std::sync::Arc::new(directory);
    let rescanned_in_each_other =
        (0..FILES_RESCANNED_IN_EACH_OTHER).fold(b"\x00\x01innermost".to_vec(), |inner, _| {
            [
                b"\x00\x01RESCANNED ".as_slice(),
                &zip_archive(&[Member::stored("inner", &inner)]),
            ]
            .concat()
        });
    let files: Vec<MeasuredFile> = [
        (
            "a tar of 4,000 files detected 800,000 times",
            "strong.tar",
            tar_detected_throughout("STRONG"),
        ),
        (
            "a tar of 4,000 files detected as often as potentially unwanted",
            "unwanted.tar",
            tar_detected_throughout("UNWANTED"),
        ),
        (
            "files in each other that 20,000 signatures each ask to scan again",
            "rescanned.bin",
            rescanned_in_each_other,
        ),
    ]
    .into_iter()
    .map(|(name, file_name, contents)| {
        let input = directory.join(file_name);
        write_file(&input, &contents).unwrap();
        MeasuredFile {
            name,
            image: image.clone(),
            input,
            unscanned: unscanned.clone(),
            directory: directory.clone(),
        }
    })
    .collect();
    let every_match = [
        ("matching.every-match", "true"),
        ("matching.potentially-unwanted", "true"),
        ("limits.scan-work", "10s"),
    ];
    let at_the_defaults = [&[SPILL_SPACE_WHATEVER_THE_DISK_HOLDS][..], &every_match].concat();
    let mut passed = peaks_passed(
        "the defaults with every match on",
        &at_the_defaults,
        &files,
        requirement,
    );
    let at_the_least: Vec<(&str, &str)> = SETTINGS_AT_THE_LEAST
        .iter()
        .copied()
        .filter(|(name, _)| !["memory.results", "memory.matching-state"].contains(name))
        .chain([
            ("memory.results", "2MiB"),
            ("memory.matching-state", "8MiB"),
        ])
        .chain(every_match)
        .collect();
    passed.extend(peaks_past(
        FIXED_STATE_RESULTS_AND_MATCHING_STATE,
        "every setting but memory.results and memory.matching-state at the least, with every match on",
        &at_the_least,
        &files,
        computed_peak(&at_the_least, requirement),
    ));
    assert!(passed.is_empty(), "{requirement}: {passed:#?}");
}

const HELD_FOR_A_LEVEL_BYTES: u64 = 16 * 1024;
const FEW_LEVELS: u64 = 3;
const LEVELS_MORE: u64 = 10;

type ArchiveHolding<'a> = dyn Fn(&[u8]) -> Vec<u8> + 'a;

fn a_level_holds_no_more_than_its_place(requirement: &str) {
    use rar_archive::{Entry as RarEntry, Format, rar_archive};
    let directory = scratch_directory("peak-from-settings-levels").unwrap();
    let image = worst_case_databases(&directory);
    let in_a_rar = |inner: &[u8]| {
        rar_archive(
            Format::Rar4,
            &[
                RarEntry::file("inner", inner),
                RarEntry::file("after", b"after"),
            ],
        )
    };
    let in_a_zip = |inner: &[u8]| {
        zip_archive(&[
            Member::stored("inner", inner),
            Member::stored("after", b"after"),
        ])
    };
    let in_a_cabinet = |inner: &[u8]| {
        use acceptance::cabinet::{Compression, File, Folder, cabinet};
        cabinet(&[Folder::of(
            Compression::Stored,
            vec![File::new("inner", inner), File::new("after", b"after")],
        )])
        .unwrap()
    };
    let archives: [(&str, &ArchiveHolding<'_>); 3] = [
        ("RAR", &in_a_rar),
        ("ZIP", &in_a_zip),
        ("CAB", &in_a_cabinet),
    ];
    for (name, holding) in archives {
        let peak_nested = |levels: u64| {
            let input = directory.join(format!("{name}-{levels}"));
            let nested = (0..levels).fold(b"innermost".to_vec(), |inner, _| holding(&inner));
            write_file(&input, &nested).unwrap();
            native_scan_under_massif(&image, &[], &input, &directory)
                .unwrap()
                .peak_heap_bytes
        };
        let for_each_level = peak_nested(FEW_LEVELS.saturating_add(LEVELS_MORE))
            .saturating_sub(peak_nested(FEW_LEVELS))
            .div_ceil(LEVELS_MORE);
        println!("a stored {name} nested in another holds {for_each_level} bytes of peak heap");
        assert!(
            for_each_level <= HELD_FOR_A_LEVEL_BYTES,
            "{requirement}: a level of {name} holds {for_each_level} bytes"
        );
    }
}

const COUNTED_SIGNATURES: usize = 20_000;
const NESTED_LEVELS: usize = 6;

fn counted_part(index: usize) -> String {
    format!("Q{index:05}")
}

fn counted_signatures_databases(directory: &Path) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        b"0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n",
    )
    .unwrap();
    let mut signatures = String::new();
    for index in 0..COUNTED_SIGNATURES {
        writeln!(
            signatures,
            "Counted.{index};Target:0;0>{};{}",
            2 * NESTED_LEVELS,
            lowercase_hex(counted_part(index).as_bytes())
        )
        .unwrap();
    }
    write_file(&databases.join("counted.ldb"), signatures.as_bytes()).unwrap();
    compile(&databases, directory, "counted").unwrap().image
}

fn every_counted_part_twice() -> Vec<u8> {
    let mut once = String::new();
    for index in 0..COUNTED_SIGNATURES {
        write!(once, "{} ", counted_part(index)).unwrap();
    }
    format!("{once}{once}").into_bytes()
}

fn zip_nested(levels: usize) -> Vec<u8> {
    let body = every_counted_part_twice();
    let mut nested = zip_archive(&[Member::stored("body", &body)]);
    for _ in 1..levels {
        nested = zip_archive(&[
            Member::stored("body", &body),
            Member::stored("inner.zip", &nested),
        ]);
    }
    nested
}

fn matching_state_is_held_once_per_scan(requirement: &str) {
    let directory = scratch_directory("peak-from-settings-nested-matching-state").unwrap();
    let image = counted_signatures_databases(&directory);
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();
    let once = directory.join("nested-once.zip");
    write_file(&once, &zip_nested(1)).unwrap();
    let deepest = directory.join("nested-deep.zip");
    write_file(&deepest, &zip_nested(NESTED_LEVELS)).unwrap();
    let peak_heap = |input: &Path| {
        native_scan_under_massif(&image, &[], input, &directory)
            .unwrap()
            .peak_heap_bytes
    };
    let nothing = peak_heap(&unscanned);
    let nested_once = peak_heap(&once);
    let nested_deep = peak_heap(&deepest);
    let one_level = nested_once.saturating_sub(nothing);
    let more_levels = nested_deep.saturating_sub(nested_once);
    println!(
        "{COUNTED_SIGNATURES} counted signatures: a ZIP nested once holds {one_level} bytes of peak heap, nested {NESTED_LEVELS} deep {more_levels} bytes more"
    );
    assert!(
        one_level >= 1024 * 1024,
        "{requirement}: one level's matching held only {one_level} bytes, too little to show whether it is held per level"
    );
    assert!(
        more_levels < one_level,
        "{requirement}: {more_levels} bytes more nested {NESTED_LEVELS} deep than once, against {one_level} for one level: the matching state is held per level"
    );
}

const PROGRAMS_SHARING_ONE_ANCHOR: usize = 2_000;
const SHARED_ANCHOR: &[u8] = b"HITS";
const CABINET_SELF_EXTRACTING_MARK: &[u8] = b"MSCF\x00\x00\x00\x00";

const SIGNATURES_PLACED_AT_VERSION_STRINGS: usize = 40;

fn worst_case_databases(directory: &Path) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        format!(
            "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n0:0:4d534346:CAB:CL_TYPE_ANY:CL_TYPE_MSCAB\n0:0:377abcaf271c:7Zip:CL_TYPE_ANY:CL_TYPE_7Z\n0:0:526172211a07:RAR:CL_TYPE_ANY:CL_TYPE_RAR\n0:0:255044462d:PDF:CL_TYPE_ANY:CL_TYPE_PDF\n0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2\n0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL\n0:0:46726f6d20:MBox:CL_TYPE_ANY:CL_TYPE_MAIL\n0:0:7b5c7274:RTF:CL_TYPE_ANY:CL_TYPE_RTF\n0:0:3c68746d6c3e:HTML:CL_TYPE_ANY:CL_TYPE_HTML\n0:0:4d5a:MZ:CL_TYPE_ANY:CL_TYPE_MSEXE\n0:0:3c3f786d6c20:XML:CL_TYPE_ANY:CL_TYPE_XML_WORD\n0:2:2d6c68:LHA:CL_TYPE_ANY:CL_TYPE_LHA_LZH\n1:*:014344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660\n1:*:{}:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX\n",
            lowercase_hex(CABINET_SELF_EXTRACTING_MARK)
        )
        .as_bytes(),
    )
    .unwrap();
    let mut signatures = String::new();
    for index in 0..PROGRAMS_SHARING_ONE_ANCHOR {
        writeln!(
            signatures,
            "Shared.Anchor.{index}:0:*:{}{}",
            lowercase_hex(SHARED_ANCHOR),
            lowercase_hex(format!("#{index:05}").as_bytes())
        )
        .unwrap();
    }
    write_file(&databases.join("shared.ndb"), signatures.as_bytes()).unwrap();
    let mut placed_at_strings = String::new();
    for index in 0..SIGNATURES_PLACED_AT_VERSION_STRINGS {
        let body = lowercase_hex(&utf16(&format!("not-listed-{index}")));
        writeln!(placed_at_strings, "Placed.At.Strings.{index}:1:VI:{body}").unwrap();
    }
    write_file(&databases.join("strings.ndb"), placed_at_strings.as_bytes()).unwrap();
    compile(&databases, directory, "worst-cases").unwrap().image
}

fn pdf_of_objects_each_naming_filters() -> Vec<u8> {
    let filters = "/AHx".repeat(64);
    let mut pdf = b"%PDF-1.4\n".to_vec();
    for number in 1..=65_536 {
        write!(
            pdf,
            "{number} 0 obj<</Length 0/Filter[{filters}]>>stream\n\nendstream endobj\n"
        )
        .unwrap();
    }
    pdf.extend_from_slice(b"trailer<</Root 1 0 R>>\n%%EOF\n");
    pdf
}

fn run_length_encoded(data: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for run in data.chunks(128) {
        encoded.push(u8::try_from(run.len().saturating_sub(1)).unwrap());
        encoded.extend_from_slice(run);
    }
    encoded.push(128);
    encoded
}

const OBJECT_STREAM_DECODED_AGAIN: &str = "/Type/ObjStm/N 1/First 4";

fn filters_of_an_object_stream_decoded_again() -> String {
    format!("/Filter[/AHx{}/JPXDecode]", "/RL".repeat(62))
}

fn object_stream_behind_those_filters() -> Vec<u8> {
    let mut stream = b"1 0 <<>>".to_vec();
    for _ in 0..62 {
        stream = run_length_encoded(&stream);
    }
    let mut stream: Vec<u8> = stream
        .iter()
        .flat_map(|byte| format!("{byte:02X}").into_bytes())
        .collect();
    stream.push(b'>');
    stream
}

fn pdf_of_object_streams_decoded_again(streams: usize) -> Vec<u8> {
    let stream = object_stream_behind_those_filters();
    let filters = filters_of_an_object_stream_decoded_again();
    let mut pdf = b"%PDF-1.4\n".to_vec();
    for number in 1..=streams {
        writeln!(
            pdf,
            "{number} 0 obj<<{OBJECT_STREAM_DECODED_AGAIN}/Length {}{filters}>>stream",
            stream.len()
        )
        .unwrap();
        pdf.extend_from_slice(&stream);
        pdf.extend_from_slice(b"\nendstream endobj\n");
    }
    pdf.extend_from_slice(b"trailer<</Root 1 0 R>>\n%%EOF\n");
    pdf
}

fn encrypted_pdf_of_object_streams_decoded_again(streams: usize) -> Vec<u8> {
    let stream = object_stream_behind_those_filters();
    let dictionary = format!(
        "{OBJECT_STREAM_DECODED_AGAIN}{}",
        filters_of_an_object_stream_decoded_again()
    );
    let parts: Vec<encrypted_pdf::Part<'_>> = (0..streams)
        .map(|_| encrypted_pdf::Part::Stream {
            dictionary: &dictionary,
            data: &stream,
        })
        .collect();
    encrypted_pdf::encrypted_pdf(encrypted_pdf::Handler::AesOfRevision6, b"", &parts)
}

fn pdf_stream_behind_flate_filters() -> Vec<u8> {
    let mut state = 7u32;
    let mut stream: Vec<u8> = (0..1 << 20)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_le_bytes()[2]
        })
        .collect();
    for _ in 0..64 {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&stream).unwrap();
        stream = encoder.finish().unwrap();
    }
    let mut pdf = format!(
        "%PDF-1.4\n1 0 obj<</Length {}/Filter[{}]>>stream\n",
        stream.len(),
        "/FlateDecode".repeat(64)
    )
    .into_bytes();
    pdf.extend_from_slice(&stream);
    pdf.extend_from_slice(b"\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n");
    pdf
}

fn cabinet_of_records(records: u16) -> Vec<u8> {
    let mut folders = Vec::new();
    let mut files = Vec::new();
    for index in 0..records {
        folders.extend_from_slice(&[0; 8]);
        files.extend_from_slice(&[0; 8]);
        files.extend_from_slice(&index.to_le_bytes());
        files.extend_from_slice(&[0; 6]);
        files.extend_from_slice(b"f\x00");
    }
    let files_at = u32::try_from(folders.len().checked_add(36).unwrap()).unwrap();
    let length = files_at
        .checked_add(u32::try_from(files.len()).unwrap())
        .unwrap();
    let mut cabinet = b"MSCF".to_vec();
    for field in [0, length, 0, files_at, 0] {
        cabinet.extend_from_slice(&field.to_le_bytes());
    }
    cabinet.extend_from_slice(&[3, 1]);
    for field in [records, records, 0, 0, 0] {
        cabinet.extend_from_slice(&field.to_le_bytes());
    }
    [cabinet, folders, files].concat()
}

fn seven_zip_header_listing_named_files(files: u32) -> Vec<u8> {
    let number = |value: u32| -> Vec<u8> {
        let [first, second, third, _] = value.to_le_bytes();
        vec![0xc0 | third, first, second]
    };
    let empty_streams = vec![0xff; usize::try_from(files.div_ceil(8)).unwrap()];
    let mut names = vec![0];
    for _ in 0..files {
        names.extend_from_slice(b"a\x00\x00\x00");
    }
    let header = [
        vec![0x01, 0x05],
        number(files),
        vec![0x0e],
        number(u32::try_from(empty_streams.len()).unwrap()),
        empty_streams,
        vec![0x11],
        number(u32::try_from(names.len()).unwrap()),
        names,
        vec![0x00, 0x00],
    ]
    .concat();
    [start_header(0, &header), header].concat()
}

fn zip_of_empty_members(members: usize) -> Vec<u8> {
    let members: Vec<Member> = (0..members)
        .map(|index| Member::stored(&format!("m{index}"), b""))
        .collect();
    zip_archive(&members)
}

fn ole2_of_storages_of_streams(storages: usize, streams: usize) -> Vec<u8> {
    let storages: Vec<Node> = (0..storages)
        .map(|storage| {
            Node::storage(
                &format!("s{storage}"),
                (0..streams)
                    .map(|stream| Node::stream(&format!("t{stream}"), b"x"))
                    .collect(),
            )
        })
        .collect();
    ole2_document(&storages)
}

fn mail_of_parts(boundary: &str, parts: usize) -> String {
    let mut message = format!(
        "From: a@example.com\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\n\n"
    );
    for _ in 0..parts {
        write!(message, "--{boundary}\nContent-Type: text/plain\n\nx\n").unwrap();
    }
    writeln!(message, "--{boundary}--").unwrap();
    message
}

fn mailbox_of_messages(messages: usize, parts: usize) -> Vec<u8> {
    let mut mailbox = String::new();
    for index in 0..messages {
        writeln!(mailbox, "From someone@example.com Sat Jan  3 01:05:34 1996").unwrap();
        mailbox.push_str(&mail_of_parts(&format!("b{index}"), parts));
    }
    mailbox.into_bytes()
}

fn workbook_of_pictures(pictures: usize) -> Vec<u8> {
    let store = picture_record(b"x").repeat(pictures);
    ole2_document(&[Node::stream("Workbook", &workbook_with_pictures(&store))])
}

fn rtf_of_groups_each_keeping_a_piece(groups: usize) -> Vec<u8> {
    let object_begun = format!("{}41414141", hex(&ole1_header(b"Package\0", 4_000)));
    let opened = format!("{object_begun}{{\\objdata ").repeat(groups);
    let closed = "}".repeat(groups);
    format!("{{\\rtf1{{\\object{{\\*\\objdata {opened}{closed}}}}}}}").into_bytes()
}

fn page_of_a_tag_naming_arguments(tag: &str, arguments: usize) -> Vec<u8> {
    format!("<html><{tag} {}>x</{tag}></html>", "b ".repeat(arguments)).into_bytes()
}

fn page_of_an_encoded_scripts_tag(values: usize) -> Vec<u8> {
    let argument = format!("a=\"{}\" ", "v".repeat(1000));
    format!(
        "<html><script language=jscript.encode {}>x</script></html>",
        argument.repeat(values)
    )
    .into_bytes()
}

fn xml_document_of_contents_in_attributes(contents: usize) -> Vec<u8> {
    let attributes = " gfxdata=\"QUJD\"".repeat(contents);
    Language::Word.document(&format!("<q{attributes}/>"))
}

fn worst_cases_measured_against_their_peak() -> Vec<MeasuredFile> {
    measured_with_the_worst_case_databases(
        "peak-from-settings-worst-cases",
        vec![
            (
                "a PDF of 65,536 objects each naming 64 filters",
                "objects.pdf",
                pdf_of_objects_each_naming_filters(),
            ),
            (
                "a PDF stream behind 64 Flate filters",
                "filters.pdf",
                pdf_stream_behind_flate_filters(),
            ),
            (
                "a PDF of 10,000 object streams through 64 filters, decoded again",
                "streams.pdf",
                pdf_of_object_streams_decoded_again(10_000),
            ),
            (
                "those 10,000 object streams enciphered with AES-256",
                "enciphered-streams.pdf",
                encrypted_pdf_of_object_streams_decoded_again(10_000),
            ),
            (
                "a CAB of 65,535 folders and files",
                "catalogue.cab",
                cabinet_of_records(u16::MAX),
            ),
            (
                "a CAB of 60,001 folders holding another, 6 deep",
                "nested.cab",
                nested(cabinet_of_records_holding),
            ),
            (
                "a 7z whose folder is still decoding holding another, 6 deep",
                "nested.7z",
                nested(seven_zip_holding),
            ),
            (
                "a RAR whose 8,000 filters wait holding another, 6 deep",
                "nested.rar",
                nested(rar_filling_its_filter_list_holding),
            ),
            (
                "a 7z header listing 200,000 named files",
                "header.7z",
                seven_zip_header_listing_named_files(200_000),
            ),
            (
                "a file of 200,000 self-extracting CAB marks",
                "marks.bin",
                CABINET_SELF_EXTRACTING_MARK.repeat(200_000),
            ),
            (
                "a file of 1 MiB repeating an anchor 2,000 signatures share",
                "anchors.bin",
                SHARED_ANCHOR.repeat(262_144),
            ),
            (
                "an LHA archive of 10,000 members",
                "members.lzh",
                lha_archive::lha_archive(&vec![
                    lha_archive::Entry::stored("m", b"a member");
                    10_000
                ]),
            ),
            (
                "a ZIP of 65,535 members",
                "members.zip",
                zip_of_empty_members(65_535),
            ),
            (
                "an OLE2 document of 150 storages of 150 streams of a byte each",
                "storages.ole2",
                ole2_of_storages_of_streams(150, 150),
            ),
            (
                "a mail message of 10,000 parts",
                "parts.eml",
                mail_of_parts("b", 10_000).into_bytes(),
            ),
            (
                "an mbox of 200 messages of 50 parts each",
                "messages.mbox",
                mailbox_of_messages(200, 50),
            ),
        ],
    )
}

fn program_listing_version_strings(resources: usize, strings: usize) -> Vec<u8> {
    let strings = vec![("key", ""); strings];
    let resources: Vec<VersionResource<'_>> = (0..resources)
        .map(|_| VersionResource::Strings(&strings))
        .collect();
    program_with_versions(&resources)
}

fn mail_looked_up_in_many_address_expressions() -> MeasuredFile {
    let directory = scratch_directory("peak-from-settings-addresses").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("monitored.pdb"), b"R:.*[.]org\n").unwrap();
    let mut allowed = String::new();
    for index in 0..200 {
        writeln!(
            allowed,
            "X:.*:.*b[a-y]{{{}}}z{index}[.]org",
            200usize.saturating_add(index % 50)
        )
        .unwrap();
    }
    write_file(&databases.join("allowed.wdb"), allowed.as_bytes()).unwrap();
    write_file(
        &databases.join("hash.hdb"),
        b"00000000000000000000000000000000:9:Test.Unused\n",
    )
    .unwrap();
    let mut state = 1u32;
    let mut letters = || {
        (0..50)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                char::from(b'a'.wrapping_add(u8::try_from(state >> 16 & 7).unwrap()))
            })
            .collect::<String>()
    };
    let mut mail = String::from(
        "From: a@b.example\r\nTo: c@d.example\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n",
    );
    for link in 0..200 {
        writeln!(
            mail,
            "<a href=\"http://elsewhere{link}.test/{}\">www.{}.org</a>",
            letters(),
            letters()
        )
        .unwrap();
    }
    let input = directory.join("links.eml");
    write_file(&input, mail.as_bytes()).unwrap();
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();
    MeasuredFile {
        name: "a mail message of 200 links looked up in 200 address expressions",
        image: compile(&databases, &directory, "addresses").unwrap().image,
        input,
        unscanned,
        directory: std::sync::Arc::new(directory),
    }
}

fn documents_measured_against_their_peak() -> Vec<MeasuredFile> {
    measured_with_the_worst_case_databases(
        "peak-from-settings-documents",
        vec![
            (
                "an Excel workbook of 200,000 pictures of a byte each",
                "pictures.xls",
                workbook_of_pictures(200_000),
            ),
            (
                "an RTF document of 65,000 groups open inside object data, each keeping a piece of an object",
                "groups.rtf",
                rtf_of_groups_each_keeping_a_piece(65_000),
            ),
            (
                "a web page whose one tag names 4,000,000 arguments",
                "arguments.html",
                page_of_a_tag_naming_arguments("a", 4_000_000),
            ),
            (
                "a web page whose script tag does",
                "script-arguments.html",
                page_of_a_tag_naming_arguments("script", 4_000_000),
            ),
            (
                "a web page whose encoded script's tag holds 20,000 values of 1,000 bytes",
                "encoded-script-arguments.html",
                page_of_an_encoded_scripts_tag(20_000),
            ),
            (
                "an XML document whose one tag holds 900,000 contents in its attributes",
                "attributes.xml",
                xml_document_of_contents_in_attributes(900_000),
            ),
            (
                "an ISO 9660 image of 12,000 files",
                "files.iso",
                a_disc_of(12_000, OrderOnTheDisc::Scattered, false),
            ),
            (
                "a Windows program of 1,467,000 strings in its version information",
                "versions.exe",
                program_listing_version_strings(450, 3_260),
            ),
        ],
    )
}

fn measured_with_the_worst_case_databases(
    scratch: &str,
    cases: Vec<(&'static str, &str, Vec<u8>)>,
) -> Vec<MeasuredFile> {
    let directory = std::sync::Arc::new(scratch_directory(scratch).unwrap());
    let image = worst_case_databases(&directory);
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();
    cases
        .into_iter()
        .map(|(name, file_name, bytes)| {
            let input = directory.join(file_name);
            write_file(&input, &bytes).unwrap();
            MeasuredFile {
                name,
                image: image.clone(),
                input,
                unscanned: unscanned.clone(),
                directory: directory.clone(),
            }
        })
        .collect()
}

const SIGNATURES_HELD_AT_ONE_POSITION: u32 = 20_000;
const SECOND_PASS_ANCHOR: &[u8] = b"SHAR";
const ARMED_PART: &[u8] = b"BB";
const MATCHING_STATE_OF_THE_HELD_POSITIONS: &str = "64MiB";
const GATED_FIRST_PARTS: u32 = 0x8000_0000;
const ARMING_FIRST_PARTS: u32 = 0xc000_0000;

fn first_part(family: u32, index: u32) -> [u8; 4] {
    (family | index).to_be_bytes()
}

fn held_positions_measured_against_their_peak() -> Vec<MeasuredFile> {
    let directory =
        std::sync::Arc::new(scratch_directory("peak-from-settings-held-positions").unwrap());
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    let mut second_pass = String::new();
    let mut armed = String::new();
    for index in 0..SIGNATURES_HELD_AT_ONE_POSITION {
        writeln!(
            second_pass,
            "Held.SecondPass.{index};Target:0;0&1;{};{}",
            lowercase_hex(&first_part(GATED_FIRST_PARTS, index)),
            lowercase_hex(SECOND_PASS_ANCHOR)
        )
        .unwrap();
        writeln!(
            armed,
            "Held.Armed.{index}:0:*:{}*{}",
            lowercase_hex(&first_part(ARMING_FIRST_PARTS, index)),
            lowercase_hex(ARMED_PART)
        )
        .unwrap();
    }
    write_file(&databases.join("held.ldb"), second_pass.as_bytes()).unwrap();
    write_file(&databases.join("held.ndb"), armed.as_bytes()).unwrap();
    let image = compile(&databases, &directory, "held-positions")
        .unwrap()
        .image;
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();
    let file_of = |family: u32, last: &[u8]| -> Vec<u8> {
        let mut contents: Vec<u8> = (0..SIGNATURES_HELD_AT_ONE_POSITION)
            .flat_map(|index| first_part(family, index))
            .collect();
        contents.extend_from_slice(last);
        contents
    };
    [
        (
            "a file reaching 20,000 second-pass programs sharing one anchor",
            "second-pass.bin",
            file_of(GATED_FIRST_PARTS, SECOND_PASS_ANCHOR),
        ),
        (
            "a file arming 20,000 parts on one 2-byte anchor and then reaching it",
            "armed.bin",
            file_of(ARMING_FIRST_PARTS, ARMED_PART),
        ),
    ]
    .into_iter()
    .map(|(name, file_name, bytes)| {
        let input = directory.join(file_name);
        write_file(&input, &bytes).unwrap();
        MeasuredFile {
            name,
            image: image.clone(),
            input,
            unscanned: unscanned.clone(),
            directory: directory.clone(),
        }
    })
    .collect()
}
