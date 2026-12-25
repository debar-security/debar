#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/help_file.rs"]
#[allow(dead_code)]
mod help_file;
#[path = "../../../acceptance/src/lzx_compression.rs"]
#[allow(dead_code)]
mod lzx_compression;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "../../../acceptance/src/repeated_strings.rs"]
#[allow(dead_code)]
mod repeated_strings;

use std::alloc::System;
use std::rc::Rc;
use std::sync::Mutex;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, HELP_FILES, ModuleContext, ModuleError, Object,
    ProducedBytesHeld, Production, Room, StoreError, StoreFault, WorkBeyondTheReference,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use help_file::HelpFile;
use lzx_compression::{FRAME_BYTES, LzxBlocks, LzxSettings};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const DECODER_HISTORY: u64 = 64 * 1024 * 1024;
const DIRECTORY_AT: usize = 120;
const DIRECTORY_HEADER_BYTES: usize = 84;
const CHUNK_BYTES: usize = 64;
const FEWEST_ENTRIES: usize = 256;
const DOUBLINGS: u32 = 4;
const SECTION_BYTES: usize = 8 * FRAME_BYTES;
const PAGE_BYTES: usize = 9;
const UNITS_FOR_AN_ENTRY: u64 = 80;
const UNITS_FOR_A_DECODED_BYTE: u64 = 3;
const STEPS_OF_AN_INDEX_THAT_LEADS_TO_ITSELF: u32 = 50_000;
const FEWEST_UNITS_FOR_A_STEP_OF_THE_INDEX: u64 = 40;
const UNITS_FOR_THE_FILE: u64 = 20_000;
const HELD_FOR_THE_WALK: usize = 512 * 1024;
const FEWEST_UNITS_FOR_AN_INTERVAL_PASSED_OVER: u64 = 40;
const FEWEST_UNITS_FOR_A_DECODER_THAT_FAILS: u64 = 600;
const MOST_UNITS_FOR_A_DECODER_THAT_FAILS: u64 = 1_500;
const FEWEST_UNITS_FOR_A_FRAME_THAT_FAILS_AFTER_ITS_TREES: u64 = 10_000;
const MOST_UNITS_FOR_A_FRAME_OF_ONE_LETTER: u64 = 12_000;
const MOST_TIMES_A_SECTION_IS_PAID_FOR: u64 = 4;
const INTERVALS_IN_TURN: usize = 8;
const DECODER_MEMORY_WITH_PLACES_FOR_MOST_OF_THEM: u64 = 768 * 1024;
const MOST_BYTES_OF_A_WINDOW_FILLED_AGAIN_FOR_A_UNIT: u64 = 140;
const MOST_UNITS_PAST_THE_LAST_CHARGE: u64 = 40_000;

struct Counted;

struct Length(u64);

struct BeyondTheReference(WorkMeter);

impl WorkBeyondTheReference for BeyondTheReference {
    fn meter(&self) -> WorkMeter {
        self.0.clone()
    }
}

impl ByteStore for Counted {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Length(0)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _: u64) {}
}

impl Production for Length {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0 = self
            .0
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0
    }

    fn read_back(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Length {
    fn length(&self) -> u64 {
        self.0
    }

    fn read_at(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
    }
}

fn opened(file: Vec<u8>, work: &WorkMeter) -> Result<usize, ModuleError> {
    opened_with(file, work, None)
}

fn opened_with(
    file: Vec<u8>,
    work: &WorkMeter,
    beyond: Option<&BeyondTheReference>,
) -> Result<usize, ModuleError> {
    opened_holding(file, work, beyond, DECODER_HISTORY)
}

fn opened_holding(
    file: Vec<u8>,
    work: &WorkMeter,
    beyond: Option<&BeyondTheReference>,
    largest_decoder_history: u64,
) -> Result<usize, ModuleError> {
    let held = ProducedBytesHeld::default();
    let context = ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: u64::MAX,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            largest_decoder_history,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::MicrosoftHelp,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        &held,
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&Counted);
    let mut context = match beyond {
        Some(beyond) => context
            .keeping_bytes_beyond_the_reference_in(&Counted)
            .reading_beyond_the_reference_within(BoundedMemory::default())
            .metering_work_beyond_the_reference_by(beyond),
        None => context,
    };
    let mut pages = HELP_FILES.open(Object::held(file, work.clone()), &mut context)?;
    let mut handed_on = 0usize;
    while let Some(output) = pages.next(&mut context)? {
        handed_on = handed_on.saturating_add(usize::from(output.hands_a_part_on()));
    }
    Ok(handed_on)
}

fn limit_the_allocator(bytes: usize) -> Result<(), &'static str> {
    ALLOCATOR
        .set_limit(bytes)
        .map_err(|()| "more is already held")
}

struct Hostile {
    case: &'static str,
    file: Vec<u8>,
    pages: usize,
    decoded: usize,
}

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of a section\n").into_bytes())
        .take(length)
        .collect()
}

fn listing(
    help: &HelpFile,
    entries: usize,
    place_of: impl Fn(usize) -> (usize, usize),
) -> HelpFile {
    (0..entries).fold(help.clone(), |help, entry| {
        let (offset, length) = place_of(entry);
        help.with_entry(&format!("/{entry:06}"), 1, offset, length)
    })
}

fn hostile_files(entries: usize) -> Option<[Hostile; 5]> {
    let section = HelpFile::default().with_unlisted_compressed(&text(SECTION_BYTES));
    let from_either_end = |entry: usize| {
        let from_the_start = entry.checked_rem(FRAME_BYTES).unwrap_or(0);
        let offset = if entry.is_multiple_of(2) {
            from_the_start
        } else {
            SECTION_BYTES.saturating_sub(from_the_start.saturating_add(PAGE_BYTES))
        };
        (offset, PAGE_BYTES)
    };
    let mut chained = section.clone();
    chained.each_interval_begins_anew = false;
    let calls = section.clone().compressed_by(LzxSettings {
        window_bits: 15,
        blocks: LzxBlocks::Verbatim,
        translation_size: Some(1 << 20),
    });
    let bytes_of = |help: HelpFile| help.written().map(|written| written.bytes);
    let replayed = entries.saturating_mul(SECTION_BYTES);
    Some([
        Hostile {
            case: "pages of one place",
            file: bytes_of(listing(&section, entries, |_| (40_000, 60_000)))?,
            pages: entries,
            decoded: SECTION_BYTES,
        },
        Hostile {
            case: "pages from either end",
            file: bytes_of(listing(&section, entries, from_either_end))?,
            pages: entries,
            decoded: SECTION_BYTES,
        },
        Hostile {
            case: "empty pages",
            file: bytes_of(listing(&section, entries, |_| (0, 0)))?,
            pages: 0,
            decoded: SECTION_BYTES,
        },
        Hostile {
            case: "only the first interval decodes",
            file: bytes_of(listing(&chained, entries, from_either_end))?,
            pages: entries.div_ceil(2),
            decoded: replayed,
        },
        Hostile {
            case: "translated calls",
            file: bytes_of(listing(&calls, entries, from_either_end))?,
            pages: entries,
            decoded: replayed,
        },
    ])
}

fn units_at_most(entries: usize, decoded: usize) -> Result<u64, std::num::TryFromIntError> {
    Ok(u64::try_from(entries)?
        .saturating_mul(UNITS_FOR_AN_ENTRY)
        .saturating_add(u64::try_from(decoded)?.saturating_mul(UNITS_FOR_A_DECODED_BYTE))
        .saturating_add(UNITS_FOR_THE_FILE))
}

#[test]
fn a_help_file_costs_work_in_step_with_what_is_decoded_and_memory_that_does_not_grow()
-> Result<(), Box<dyn std::error::Error>> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for doubling in 0..DOUBLINGS {
        let entries = FEWEST_ENTRIES << doubling;
        for hostile in hostile_files(entries).ok_or("a file could not be written")? {
            let case = hostile.case;
            let work = WorkMeter::unlimited();
            limit_the_allocator(ALLOCATOR.allocated().saturating_add(HELD_FOR_THE_WALK))?;
            let handed_on = opened(hostile.file, &work);
            limit_the_allocator(usize::MAX)?;

            assert_eq!(
                handed_on.map_err(|error| format!("{error:?}"))?,
                hostile.pages,
                "{case}"
            );
            let most = units_at_most(entries, hostile.decoded)?;
            assert!(
                work.spent() <= most,
                "{case}: {} units for {entries} entries, more than {most}",
                work.spent()
            );
        }
    }
    Ok(())
}

#[test]
fn reading_a_help_file_stops_soon_after_its_work_runs_out() -> Result<(), &'static str> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for hostile in hostile_files(FEWEST_ENTRIES).ok_or("a file could not be written")? {
        let case = hostile.case;
        let unlimited = WorkMeter::unlimited();
        assert!(opened(hostile.file.clone(), &unlimited).is_ok(), "{case}");
        for part in 1..8 {
            let allowed = unlimited.spent().saturating_mul(part) / 8;
            let work = WorkMeter::allowing(allowed);
            assert!(
                matches!(
                    opened(hostile.file.clone(), &work),
                    Err(ModuleError::Input(InputError::WorkSpent))
                ),
                "{case}: {part} eighths of the work"
            );
            assert!(
                work.spent() <= allowed.saturating_add(MOST_UNITS_PAST_THE_LAST_CHARGE),
                "{case}: {} units spent where {allowed} were allowed",
                work.spent()
            );
        }
    }
    Ok(())
}

#[test]
fn a_section_is_paid_for_by_what_its_decoding_costs() -> Result<(), Box<dyn std::error::Error>> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let one_letter = vec![b'a'; SECTION_BYTES];
    let without_a_pattern: Vec<u8> = (0..SECTION_BYTES)
        .scan(1u32, |state, _| {
            *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            Some(state.to_be_bytes()[0])
        })
        .collect();
    for (case, bytes, blocks, least_for_a_hundred_bytes, most_for_a_hundred_bytes) in [
        ("long matches", &one_letter, LzxBlocks::Verbatim, 5, 25),
        (
            "copied bytes",
            &text(SECTION_BYTES),
            LzxBlocks::Uncompressed,
            75,
            200,
        ),
        (
            "bytes of no pattern",
            &without_a_pattern,
            LzxBlocks::Verbatim,
            250,
            600,
        ),
    ] {
        let help = HelpFile::of(&[("/page.htm", bytes)]).compressed_by(LzxSettings {
            window_bits: 16,
            blocks,
            translation_size: None,
        });
        let work = WorkMeter::unlimited();
        opened(help.written().ok_or("not written")?.bytes, &work)
            .map_err(|error| format!("{error:?}"))?;
        let decoded = u64::try_from(SECTION_BYTES)?;
        let paid = decoded.saturating_mul(least_for_a_hundred_bytes) / 100
            ..=(decoded.saturating_mul(most_for_a_hundred_bytes) / 100)
                .saturating_add(UNITS_FOR_THE_FILE);
        assert!(
            paid.contains(&work.spent()),
            "{case}: {} units",
            work.spent()
        );
    }
    Ok(())
}

fn section_that_does_not_decode(intervals: usize) -> Option<HelpFile> {
    let mut help =
        HelpFile::default().with_unlisted_compressed(&vec![0; intervals.checked_mul(FRAME_BYTES)?]);
    help.interval_frames = 1;
    let mut table: Vec<u8> = [2, u32::try_from(intervals).ok()?, 8, 40]
        .iter()
        .flat_map(|number: &u32| number.to_le_bytes())
        .collect();
    let length = u64::try_from(help.compressed.len()).ok()?;
    let frame = u64::try_from(FRAME_BYTES).ok()?;
    for number in [length, frame, frame] {
        table.extend_from_slice(&number.to_le_bytes());
    }
    table.resize(table.len().checked_add(intervals.checked_mul(8)?)?, 0);
    help.table = Some(table);
    Some(help)
}

fn overwritten(help: &HelpFile, at_the_start_of_the_section: &[u8]) -> Option<Vec<u8>> {
    let written = help.written()?;
    let mut bytes = written.bytes;
    let start = *written.frames_at.first()?;
    let end = start.checked_add(at_the_start_of_the_section.len())?;
    bytes
        .get_mut(start..end)?
        .copy_from_slice(at_the_start_of_the_section);
    Some(bytes)
}

#[test]
fn passing_over_the_same_intervals_that_do_not_decode_is_paid_for_each_time() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (entries, intervals) = (32usize, 64usize);
    let help = section_that_does_not_decode(intervals)
        .unwrap_or_else(|| panic!("the file was not written"));
    let help = (0..entries).fold(help, |help, entry| {
        help.with_entry(
            &format!("::{entry:06}"),
            1,
            0,
            intervals.saturating_mul(FRAME_BYTES),
        )
    });
    let file =
        overwritten(&help, &[0xff; 64]).unwrap_or_else(|| panic!("the file was not written"));
    let passed_over = u64::try_from(entries.saturating_mul(intervals)).unwrap_or(u64::MAX);
    let least = passed_over.saturating_mul(FEWEST_UNITS_FOR_AN_INTERVAL_PASSED_OVER);

    let beyond = BeyondTheReference(WorkMeter::unlimited());
    assert!(opened_with(file.clone(), &WorkMeter::unlimited(), Some(&beyond)).is_ok());
    assert!(beyond.0.spent() >= least, "{} units", beyond.0.spent());

    let bounded = BeyondTheReference(WorkMeter::allowing(least / 2));
    assert!(opened_with(file, &WorkMeter::unlimited(), Some(&bounded)).is_ok());
    assert!(
        bounded.0.spent() <= (least / 2).saturating_add(MOST_UNITS_PAST_THE_LAST_CHARGE),
        "{} units",
        bounded.0.spent()
    );
}

#[test]
fn a_page_is_paid_for_only_as_far_as_it_reaches_into_its_interval() -> Result<(), &'static str> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let intervals = 16usize;
    let cheap_and_dear_frames: Vec<u8> = (0..intervals)
        .flat_map(|_| {
            std::iter::repeat_n(b'a', FRAME_BYTES).chain(bytes_without_a_pattern(FRAME_BYTES))
        })
        .collect();
    let help = HelpFile::default().with_unlisted_compressed(&cheap_and_dear_frames);
    assert_eq!(help.interval_frames, 2);
    let help = listing(&help, intervals, |entry| {
        let interval = intervals.saturating_sub(entry.saturating_add(1));
        (
            interval.saturating_mul(2).saturating_mul(FRAME_BYTES),
            PAGE_BYTES,
        )
    });
    let work = WorkMeter::unlimited();
    let handed_on = opened(help.written().ok_or("not written")?.bytes, &work);
    assert!(matches!(handed_on, Ok(pages) if pages == intervals));
    let most = u64::try_from(intervals)
        .unwrap_or(u64::MAX)
        .saturating_mul(MOST_UNITS_FOR_A_FRAME_OF_ONE_LETTER)
        .saturating_add(UNITS_FOR_THE_FILE);
    assert!(work.spent() <= most, "{} units", work.spent());
    Ok(())
}

fn bytes_without_a_pattern(length: usize) -> Vec<u8> {
    (0..length)
        .scan(1u32, |state, _| {
            *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            Some(state.to_be_bytes()[0])
        })
        .collect()
}

#[test]
fn pages_that_go_from_one_interval_to_another_and_back_decode_neither_anew_each_time()
-> Result<(), &'static str> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = 32usize;
    let section = bytes_without_a_pattern(frames.saturating_mul(2).saturating_mul(FRAME_BYTES));
    let help = HelpFile {
        interval_frames: frames,
        ..HelpFile::default()
    }
    .with_unlisted_compressed(&section);
    let pages = frames.saturating_mul(4);
    let paid = |frame_of: &dyn Fn(usize) -> usize| {
        let help = listing(&help, pages, |entry| {
            let offset = if entry.is_multiple_of(2) {
                frame_of(entry / 2).saturating_mul(FRAME_BYTES)
            } else {
                section.len()
            };
            (offset, PAGE_BYTES)
        });
        let work = WorkMeter::unlimited();
        let handed_on = opened(help.written().ok_or("not written")?.bytes, &work);
        assert!(matches!(handed_on, Ok(handed_on) if handed_on == pages / 2));
        Ok::<_, &'static str>(work.spent())
    };
    let in_order = paid(&|page| page)?;
    let back_and_forth = paid(&|page| {
        page.checked_rem(2)
            .unwrap_or(0)
            .saturating_mul(frames)
            .saturating_add(page / 2)
    })?;
    assert!(
        back_and_forth <= in_order.saturating_mul(MOST_TIMES_A_SECTION_IS_PAID_FOR),
        "{back_and_forth} units, {in_order} in order"
    );
    Ok(())
}

#[test]
fn intervals_there_are_no_places_for_cost_the_others_theirs_in_no_order_of_the_pages()
-> Result<(), &'static str> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = 16usize;
    let section = bytes_without_a_pattern(
        INTERVALS_IN_TURN
            .saturating_mul(frames)
            .saturating_mul(FRAME_BYTES),
    );
    let help = HelpFile {
        interval_frames: frames,
        ..HelpFile::default()
    }
    .with_unlisted_compressed(&section);
    let pages = INTERVALS_IN_TURN.saturating_mul(frames);
    let last = INTERVALS_IN_TURN.saturating_sub(1);
    let paid = |largest_decoder_history: u64, turn: &dyn Fn(usize, usize) -> usize| {
        let file = listing(&help, pages.saturating_mul(2), |entry| {
            if !entry.is_multiple_of(2) {
                return (section.len(), PAGE_BYTES);
            }
            let page = entry / 2;
            let round = page.checked_div(INTERVALS_IN_TURN).unwrap_or(0);
            let interval = turn(round, page.checked_rem(INTERVALS_IN_TURN).unwrap_or(0));
            let frame = interval.saturating_mul(frames).saturating_add(round);
            (frame.saturating_mul(FRAME_BYTES), PAGE_BYTES)
        })
        .written()
        .ok_or("not written")?
        .bytes;
        let work = WorkMeter::unlimited();
        let handed_on = opened_holding(file, &work, None, largest_decoder_history);
        assert!(matches!(handed_on, Ok(handed_on) if handed_on == pages));
        Ok::<_, &'static str>(work.spent())
    };
    let forth = |_: usize, turn: usize| turn;
    let back = |_: usize, turn: usize| last.saturating_sub(turn);
    let to_and_fro = |round: usize, turn: usize| {
        if round.is_multiple_of(2) {
            turn
        } else {
            last.saturating_sub(turn)
        }
    };
    let with_places_for_all = paid(DECODER_HISTORY, &forth)?;
    let orders: [&dyn Fn(usize, usize) -> usize; 3] = [&forth, &back, &to_and_fro];
    for (order, turn) in orders.into_iter().enumerate() {
        let paid = paid(DECODER_MEMORY_WITH_PLACES_FOR_MOST_OF_THEM, turn)?;
        assert!(
            paid <= with_places_for_all.saturating_mul(MOST_TIMES_A_SECTION_IS_PAID_FOR),
            "order {order}: {paid} units, {with_places_for_all} with places for all"
        );
    }
    Ok(())
}

#[test]
fn a_window_filled_again_for_a_decoder_that_goes_on_is_paid_for_by_its_bytes()
-> Result<(), &'static str> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = 64usize;
    let section = vec![b'a'; frames.saturating_mul(2).saturating_mul(FRAME_BYTES)];
    let pages = frames.saturating_mul(2);
    let paid = |window_bits: u32| {
        let help = HelpFile {
            interval_frames: frames,
            ..HelpFile::default()
        }
        .with_unlisted_compressed(&section)
        .compressed_by(LzxSettings {
            window_bits,
            blocks: LzxBlocks::Verbatim,
            translation_size: None,
        });
        let file = listing(&help, pages.saturating_mul(2), |entry| {
            if !entry.is_multiple_of(2) {
                return (section.len(), PAGE_BYTES);
            }
            let page = entry / 2;
            let interval = page.checked_rem(2).unwrap_or(0);
            let frame = interval.saturating_mul(frames).saturating_add(page / 2);
            (frame.saturating_mul(FRAME_BYTES), PAGE_BYTES)
        })
        .written()
        .ok_or("not written")?
        .bytes;
        let work = WorkMeter::unlimited();
        assert!(matches!(opened(file, &work), Ok(handed_on) if handed_on == pages));
        Ok::<_, &'static str>(work.spent())
    };
    let small = paid(15)?;
    let large = paid(21)?;
    let filled_again_in_the_large_one: usize = (1..frames)
        .map(|decoded| decoded.saturating_sub(1).saturating_mul(FRAME_BYTES))
        .sum::<usize>()
        .saturating_mul(2);
    let owed = u64::try_from(filled_again_in_the_large_one)
        .unwrap_or(0)
        .checked_div(MOST_BYTES_OF_A_WINDOW_FILLED_AGAIN_FOR_A_UNIT)
        .unwrap_or(0);
    assert!(
        large >= small.saturating_add(owed),
        "{large} units with a window of 2 MiB, {small} with one of 32 KiB, {owed} owed"
    );
    Ok(())
}

#[test]
fn a_frame_no_page_reaches_is_not_decoded_whatever_the_order_of_the_pages()
-> Result<(), &'static str> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = 16usize;
    let read = 4usize;
    let mut interval = vec![b'a'; read.saturating_mul(FRAME_BYTES)];
    interval.extend(bytes_without_a_pattern(
        frames.saturating_sub(read).saturating_mul(FRAME_BYTES),
    ));
    let section = interval.repeat(2);
    let help = HelpFile {
        interval_frames: frames,
        ..HelpFile::default()
    }
    .with_unlisted_compressed(&section);
    let pages = read.saturating_mul(2);
    let work = WorkMeter::unlimited();
    let beyond = BeyondTheReference(WorkMeter::unlimited());
    let file = listing(&help, pages.saturating_mul(2), |entry| {
        if entry.is_multiple_of(2) {
            return (section.len(), PAGE_BYTES);
        }
        let page = entry / 2;
        let frame = page
            .checked_rem(2)
            .unwrap_or(0)
            .saturating_mul(frames)
            .saturating_add(page / 2);
        (frame.saturating_mul(FRAME_BYTES), PAGE_BYTES)
    })
    .written()
    .ok_or("not written")?
    .bytes;
    assert!(opened_with(file, &work, Some(&beyond)).is_ok());
    let for_each_page =
        MOST_UNITS_FOR_A_FRAME_OF_ONE_LETTER.saturating_mul(u64::try_from(pages).unwrap_or(0));
    assert!(
        work.spent() <= UNITS_FOR_THE_FILE.saturating_add(for_each_page),
        "{} units",
        work.spent()
    );
    Ok(())
}

#[test]
fn an_interval_decoded_further_is_paid_for_by_whoever_needs_more_of_it() -> Result<(), &'static str>
{
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = 16usize;
    let mut section = vec![b'a'; FRAME_BYTES];
    section.extend(bytes_without_a_pattern(
        frames
            .saturating_mul(FRAME_BYTES)
            .saturating_sub(FRAME_BYTES),
    ));
    let help = HelpFile {
        interval_frames: frames,
        ..HelpFile::default()
    }
    .with_unlisted_compressed(&section);
    let file = listing(&help, 1, |_| (0, PAGE_BYTES))
        .written()
        .ok_or("not written")?
        .bytes;
    let work = WorkMeter::unlimited();
    let beyond = BeyondTheReference(WorkMeter::unlimited());
    assert!(opened_with(file, &work, Some(&beyond)).is_ok());
    assert!(
        work.spent() <= UNITS_FOR_THE_FILE.saturating_add(MOST_UNITS_FOR_A_FRAME_OF_ONE_LETTER),
        "{} units",
        work.spent()
    );
    let decoded = u64::try_from(section.len()).unwrap_or(u64::MAX);
    assert!(beyond.0.spent() >= decoded, "{} units", beyond.0.spent());
    Ok(())
}

#[test]
fn a_decoder_that_fails_at_once_is_not_paid_for_the_bytes_read_ahead_of_it() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let intervals = 64usize;
    let help = section_that_does_not_decode(intervals)
        .unwrap_or_else(|| panic!("the file was not written"));
    let mut help = listing(&help, intervals, |entry| {
        (entry.saturating_mul(FRAME_BYTES), FRAME_BYTES)
    });
    help.after_the_compressed_data = vec![0xff; 8192];
    let file =
        overwritten(&help, &[0xff; 64]).unwrap_or_else(|| panic!("the file was not written"));
    let work = WorkMeter::unlimited();
    assert!(opened(file, &work).is_ok());
    let most = u64::try_from(intervals)
        .unwrap_or(u64::MAX)
        .saturating_mul(MOST_UNITS_FOR_A_DECODER_THAT_FAILS)
        .saturating_add(UNITS_FOR_THE_FILE);
    assert!(work.spent() <= most, "{} units", work.spent());
}

#[test]
fn an_interval_that_fails_is_paid_for_by_what_was_built_before_it_failed() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let intervals = 64usize;
    let settings = LzxSettings {
        window_bits: 16,
        blocks: LzxBlocks::Verbatim,
        translation_size: None,
    };
    let Some(mut fails_after_its_trees) =
        lzx_compression::lzx_frames(&text(FRAME_BYTES), settings).map(|frames| frames.concat())
    else {
        panic!("the frame was not written");
    };
    let decodes = fails_after_its_trees.len() / 2;
    if let Some(rest) = fails_after_its_trees.get_mut(decodes..) {
        rest.fill(0xff);
    }
    for (case, bytes, least) in [
        (
            "at once",
            vec![0xff; 64],
            FEWEST_UNITS_FOR_A_DECODER_THAT_FAILS,
        ),
        (
            "after its trees",
            fails_after_its_trees,
            FEWEST_UNITS_FOR_A_FRAME_THAT_FAILS_AFTER_ITS_TREES,
        ),
    ] {
        let mut help = section_that_does_not_decode(intervals)
            .unwrap_or_else(|| panic!("{case}: the file was not written"));
        help.after_the_compressed_data = vec![0xff; bytes.len()];
        let help = listing(&help, intervals, |entry| {
            (entry.saturating_mul(FRAME_BYTES), FRAME_BYTES)
        });
        let file = overwritten(&help, &bytes).unwrap_or_else(|| panic!("{case}: not written"));
        let work = WorkMeter::unlimited();
        assert!(opened(file, &work).is_ok(), "{case}");
        let least = u64::try_from(intervals)
            .unwrap_or(u64::MAX)
            .saturating_mul(least);
        assert!(work.spent() >= least, "{case}: {} units", work.spent());
    }
}

fn overwrite(bytes: &mut [u8], at: usize, with: &[u8]) -> Result<(), &'static str> {
    at.checked_add(with.len())
        .and_then(|end| bytes.get_mut(at..end))
        .ok_or("a field lies outside")?
        .copy_from_slice(with);
    Ok(())
}

#[test]
fn an_index_that_leads_to_itself_is_paid_for_at_each_step() -> Result<(), &'static str> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut file = HelpFile::of(&[("/page.htm", &text(900))])
        .written()
        .ok_or("the file was not written")?
        .bytes;
    let mut directory = file
        .get(DIRECTORY_AT..DIRECTORY_AT + DIRECTORY_HEADER_BYTES)
        .ok_or("the file has no directory")?
        .to_vec();
    let moved_to = u64::try_from(file.len()).unwrap_or(u64::MAX);
    let nothing_listed = [b"PMGL".as_slice(), &[0; CHUNK_BYTES - 4]].concat();
    let mut leads_to_itself = [b"PMGI".as_slice(), &[0; CHUNK_BYTES - 4]].concat();
    overwrite(&mut leads_to_itself, 8, &[1, b':', 1])?;
    overwrite(&mut leads_to_itself, CHUNK_BYTES - 2, &[1, 0])?;
    let chunk_bytes = u32::try_from(CHUNK_BYTES).unwrap_or(0);
    overwrite(&mut directory, 16, &chunk_bytes.to_le_bytes())?;
    overwrite(&mut directory, 28, &1u32.to_le_bytes())?;
    overwrite(&mut directory, 32, &[0; 8])?;
    overwrite(
        &mut directory,
        44,
        &STEPS_OF_AN_INDEX_THAT_LEADS_TO_ITSELF.to_le_bytes(),
    )?;
    overwrite(&mut file, 72, &moved_to.to_le_bytes())?;
    overwrite(&mut file, 104, &(1u64 << 40).to_le_bytes())?;
    for part in [&directory, &nothing_listed, &leads_to_itself] {
        file.extend_from_slice(part);
    }
    let beyond = BeyondTheReference(WorkMeter::unlimited());
    let work = WorkMeter::unlimited();
    assert!(opened_with(file, &work, Some(&beyond)).is_ok());
    let least = u64::from(STEPS_OF_AN_INDEX_THAT_LEADS_TO_ITSELF)
        .saturating_mul(FEWEST_UNITS_FOR_A_STEP_OF_THE_INDEX);
    let spent = work.spent().saturating_add(beyond.0.spent());
    assert!(spent >= least, "{spent} units");
    Ok(())
}
