use std::collections::BTreeMap;

use acceptance::help_file::{Entry, HelpFile, RESET_TABLE_ENTRY_BYTES, RESET_TABLE_HEADER_BYTES};
use acceptance::lzx_compression::FRAME_BYTES;

use crate::assembling::FilePart;
use crate::choice_by_number::choice_of;
use crate::help_files_together::carried_together;
use crate::lzx_interval::Interval;

const SMALLEST_WINDOW_BITS: u32 = 15;
const WINDOWS: u32 = 7;
const FRAMES_OF_AN_INTERVAL: [usize; 4] = [1, 2, 4, 8];
const MOST_FRAMES: usize = 32 * 1024;
const LARGEST_COMPRESSED: usize = 64 * 1024 * 1024;
const READ_PAST_THE_LAST_INTERVAL: usize = 4096;
const PAGE: usize = 6;
const PAGE_AT: usize = 7;
const PAGES_ACROSS_ALL: usize = 32;
const SYSTEM_ENTRIES: usize = 64;
const TABLE_VERSION: u32 = 2;

const LAYOUTS: [Layout; 11] = [
    Layout::EachIntervalAPage,
    Layout::APieceOfEach,
    Layout::AByteOfEach,
    Layout::OnePageAcrossAll,
    Layout::ASystemEntryAcrossAll,
    Layout::NothingListed,
    Layout::PagesAcrossAll,
    Layout::FromEitherEnd,
    Layout::AcrossEachBorder,
    Layout::SystemEntriesAcrossAll,
    Layout::EverySecondInterval,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    EachIntervalAPage,
    APieceOfEach,
    AByteOfEach,
    OnePageAcrossAll,
    ASystemEntryAcrossAll,
    NothingListed,
    PagesAcrossAll,
    FromEitherEnd,
    AcrossEachBorder,
    SystemEntriesAcrossAll,
    EverySecondInterval,
}

#[derive(Debug, Clone, Copy)]
struct Settings {
    window_bits: u32,
    frames: usize,
    layout: Layout,
}

impl Settings {
    fn written_in(name: &[u8]) -> Self {
        let [window, frames, layout] =
            [0, 1, 2].map(|at| name.get(at).copied().unwrap_or_default());
        Self {
            window_bits: SMALLEST_WINDOW_BITS.saturating_add(u32::from(window) % WINDOWS),
            frames: choice_of(&FRAMES_OF_AN_INTERVAL, usize::from(frames), 1),
            layout: choice_of(&LAYOUTS, usize::from(layout), Layout::EachIntervalAPage),
        }
    }
}

#[must_use]
pub fn ordinary_intervals() -> Vec<FilePart> {
    let text_then_matches = [0x92, 0x64, 0x3d, 0x26, 0x5d];
    let bytes_of_no_pattern = [0xf0];
    let stored = [0xfb];
    [&text_then_matches[..], &bytes_of_no_pattern, &stored]
        .into_iter()
        .map(|steps| FilePart {
            name: vec![0, 0, 0],
            contents: steps.to_vec(),
        })
        .collect()
}

#[must_use]
pub fn help_file_of_intervals(parts: &[FilePart]) -> Vec<u8> {
    let Some(first) = parts.first() else {
        return Vec::new();
    };
    let settings = Settings::written_in(&first.name);
    let intervals = MOST_FRAMES.checked_div(settings.frames).unwrap_or(1).max(1);
    carried_together(
        parts
            .chunks(intervals)
            .map(|parts| one_help_file(parts, settings).unwrap_or_default())
            .collect(),
    )
}

struct Compressed {
    encoded: Vec<u8>,
    frames_at: Vec<usize>,
}

fn compressed(parts: &[FilePart], settings: Settings) -> Option<Compressed> {
    let mut written: BTreeMap<&[u8], Interval> = BTreeMap::new();
    let mut order: Vec<&[u8]> = Vec::new();
    for part in parts {
        let steps = part.contents.as_slice();
        if !written.contains_key(steps) {
            let interval = Interval::following(steps, settings.window_bits, settings.frames)?;
            written.insert(steps, interval);
            order.push(steps);
        }
    }
    order.sort_by_key(|steps| {
        written
            .get(steps)
            .is_some_and(|interval| interval.needs_the_input_to_end)
    });
    let mut encoded = Vec::new();
    let mut places: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    let mut the_input_ends = false;
    for steps in order {
        let interval = written.get(steps)?;
        let mut frames_at = Vec::new();
        for frame in 0..settings.frames {
            frames_at.push(encoded.len());
            encoded.extend_from_slice(interval.frames.get(frame).map_or(&[], Vec::as_slice));
        }
        the_input_ends = interval.needs_the_input_to_end;
        places.insert(steps, frames_at);
        if encoded.len() > LARGEST_COMPRESSED {
            return None;
        }
    }
    if !the_input_ends {
        encoded.extend([0; READ_PAST_THE_LAST_INTERVAL]);
    }
    let frames_at = parts
        .iter()
        .filter_map(|part| places.get(part.contents.as_slice()))
        .flatten()
        .copied()
        .collect();
    Some(Compressed { encoded, frames_at })
}

fn one_help_file(parts: &[FilePart], settings: Settings) -> Option<Vec<u8>> {
    let Compressed { encoded, frames_at } = compressed(parts, settings)?;
    let interval_bytes = settings.frames.checked_mul(FRAME_BYTES)?;
    let decoded = parts.len().checked_mul(interval_bytes)?;
    let mut help = HelpFile {
        entries: entries(settings.layout, parts.len(), interval_bytes),
        interval_frames: settings.frames,
        table: Some(reset_table(&frames_at, encoded.len(), decoded)?),
        encoded: Some(encoded),
        declared_length: Some(u64::try_from(decoded).ok()?),
        ..HelpFile::default()
    };
    help.compressed_with.window_bits = settings.window_bits;
    help.written().map(|written| written.bytes)
}

fn reset_table(frames_at: &[usize], encoded: usize, decoded: usize) -> Option<Vec<u8>> {
    let mut table: Vec<u8> = [
        TABLE_VERSION,
        u32::try_from(frames_at.len()).ok()?,
        u32::try_from(RESET_TABLE_ENTRY_BYTES).ok()?,
        u32::try_from(RESET_TABLE_HEADER_BYTES).ok()?,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    for number in [decoded, encoded, FRAME_BYTES].iter().chain(frames_at) {
        table.extend_from_slice(&u64::try_from(*number).ok()?.to_le_bytes());
    }
    Some(table)
}

fn entries(layout: Layout, intervals: usize, interval_bytes: usize) -> Vec<Entry> {
    let decoded = intervals.saturating_mul(interval_bytes);
    let start = |interval: usize| interval.saturating_mul(interval_bytes);
    let page = |number: usize, offset: usize, length: usize| {
        Entry::new(&format!("/{number:06}"), 1, offset, length)
    };
    let of_each = |onward: usize, length: usize| {
        (0..intervals)
            .map(|interval| page(interval, start(interval).saturating_add(onward), length))
            .collect()
    };
    match layout {
        Layout::EachIntervalAPage => of_each(0, interval_bytes),
        Layout::APieceOfEach => of_each(PAGE_AT, PAGE),
        Layout::AByteOfEach => of_each(PAGE_AT, 1),
        Layout::OnePageAcrossAll => vec![page(0, 0, decoded)],
        Layout::ASystemEntryAcrossAll => vec![Entry::new("::everything", 1, 0, decoded)],
        Layout::NothingListed => Vec::new(),
        Layout::PagesAcrossAll => (0..PAGES_ACROSS_ALL)
            .map(|number| page(number, number, decoded.saturating_sub(PAGES_ACROSS_ALL)))
            .collect(),
        Layout::FromEitherEnd => (0..intervals)
            .map(|number| {
                let half = number >> 1;
                let interval = if number & 1 == 0 {
                    half
                } else {
                    intervals.saturating_sub(half).saturating_sub(1)
                };
                page(number, start(interval), PAGE)
            })
            .collect(),
        Layout::AcrossEachBorder => (1..intervals)
            .map(|interval| {
                let half = interval_bytes >> 1;
                page(
                    interval,
                    start(interval).saturating_sub(half),
                    interval_bytes,
                )
            })
            .collect(),
        Layout::SystemEntriesAcrossAll => (0..SYSTEM_ENTRIES)
            .map(|number| Entry::new(&format!("::{number:02}"), 1, 0, decoded))
            .collect(),
        Layout::EverySecondInterval => (0..intervals)
            .step_by(2)
            .map(|interval| page(interval, start(interval), interval_bytes))
            .collect(),
    }
}
