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
    ProducedBytesHeld, Production, Room, StoreError, StoreFault,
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
const FEWEST_ENTRIES: usize = 256;
const DOUBLINGS: u32 = 4;
const SECTION_BYTES: usize = 8 * FRAME_BYTES;
const PAGE_BYTES: usize = 9;
const UNITS_FOR_AN_ENTRY: u64 = 80;
const UNITS_FOR_A_DECODED_BYTE: u64 = 3;
const UNITS_FOR_THE_FILE: u64 = 20_000;
const HELD_FOR_THE_WALK: usize = 512 * 1024;
const MOST_UNITS_PAST_THE_LAST_CHARGE: u64 = 40_000;

struct Counted;

struct Length(u64);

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
    let held = ProducedBytesHeld::default();
    let mut context = ModuleContext::new(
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
            largest_decoder_history: DECODER_HISTORY,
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
