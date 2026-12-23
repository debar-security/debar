#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/src/quantum_compression.rs"]
#[allow(dead_code, unreachable_pub)]
mod quantum_compression;

use std::alloc::System;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    ByteStore, CABINET_ARCHIVES, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object,
    PartBytes, ProducedBytesHeld, Production, Reached, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use quantum_compression::{
    FRAME_BYTES, LONGEST_MATCH, QUANTUM_WINDOW_BITS, QuantumStep, farthest_offset, quantum_decoded,
    quantum_frames,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

const QUANTUM: u16 = 2;
const HISTORY_FOR_EVERY_WINDOW: u64 = 64 * 1024 * 1024;
const NO_HISTORY: u64 = 0;
const RANDOM_FOLDERS: u64 = 600;

struct InMemory;

struct Kept(Vec<u8>);

impl ByteStore for InMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept(Vec::new())))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Kept {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

fn context(
    held: &ProducedBytesHeld,
    largest_decoder_history: u64,
    largest_file: Option<u64>,
) -> ModuleContext<'_> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file,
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
            current_kind: ObjectKind::MicrosoftCabinet,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        held,
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct File {
    bytes: Vec<u8>,
    reached: Vec<Reached>,
}

impl File {
    fn is_named_damaged(&self) -> bool {
        self.reached
            .contains(&Reached::Silently(Limit::DamagedStructure))
    }
}

fn files_within(
    cabinet: &[u8],
    work: WorkMeter,
    history: u64,
    largest_file: Option<u64>,
) -> Result<Vec<File>, ModuleError> {
    let held = ProducedBytesHeld::default();
    let mut opening = context(&held, history, largest_file);
    let mut outputs = CABINET_ARCHIVES.open(Object::held(cabinet.to_vec(), work), &mut opening)?;
    let mut files: Vec<File> = Vec::new();
    loop {
        let mut walking = context(&held, history, largest_file);
        let output = outputs.next(&mut walking);
        if let Some(last) = files.last_mut() {
            last.reached.extend(walking.into_refusals());
        }
        match output? {
            Some(ModuleOutput::Entry(_)) => files.push(File::default()),
            Some(ModuleOutput::Part(part)) => {
                let PartBytes::Kept(kept) = part.bytes else {
                    panic!("a decoded file is kept");
                };
                let mut read = vec![0; usize::try_from(kept.length()).unwrap()];
                kept.read_at(0, &mut read)?;
                files.last_mut().unwrap().bytes = read;
            }
            Some(_) => {}
            None => return Ok(files),
        }
    }
}

fn files_of(cabinet: &[u8], history: u64) -> Vec<File> {
    files_within(cabinet, WorkMeter::unlimited(), history, None).unwrap()
}

#[derive(Debug, Clone, Copy)]
struct Listed {
    folder: u16,
    offset: usize,
    length: usize,
}

const fn listed(offset: usize, length: usize) -> Listed {
    Listed {
        folder: 0,
        offset,
        length,
    }
}

fn cabinet_of(window_bits: u32, folders: &[Vec<Vec<u8>>], files: &[Listed]) -> Vec<u8> {
    let compression = QUANTUM | u16::try_from(window_bits).unwrap() << 8;
    let files_at = 36 + 8 * folders.len();
    let mut data_at = files_at + 18 * files.len();
    let mut cabinet = b"MSCF\0\0\0\0\0\0\0\0\0\0\0\0".to_vec();
    cabinet.extend_from_slice(&u32::try_from(files_at).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&[0, 0, 0, 0, 3, 1]);
    cabinet.extend_from_slice(&u16::try_from(folders.len()).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&u16::try_from(files.len()).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&[0; 6]);
    for blocks in folders {
        cabinet.extend_from_slice(&u32::try_from(data_at).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&u16::try_from(blocks.len()).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&compression.to_le_bytes());
        data_at += blocks.iter().map(|block| 8 + block.len()).sum::<usize>();
    }
    for file in files {
        cabinet.extend_from_slice(&u32::try_from(file.length).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&u32::try_from(file.offset).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&file.folder.to_le_bytes());
        cabinet.extend_from_slice(b"\0\0\0\0\0\0f\0");
    }
    for block in folders.iter().flatten() {
        cabinet.extend_from_slice(&[0; 4]);
        cabinet.extend_from_slice(&u16::try_from(block.len()).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&0x8000u16.to_le_bytes());
        cabinet.extend_from_slice(block);
    }
    let length = u32::try_from(cabinet.len()).unwrap().to_le_bytes();
    cabinet[8..12].copy_from_slice(&length);
    cabinet
}

struct Random(u64);

impl Random {
    fn from(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    fn below(&mut self, count: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(count.max(1)).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        u8::try_from(self.below(256)).unwrap()
    }
}

fn random_steps(random: &mut Random, window_bits: u32, least_length: usize) -> Vec<QuantumStep> {
    let mut steps = Vec::new();
    let mut at = 0usize;
    let literals_in_ten = random.below(10);
    while at < least_length {
        let left_in_the_frame = FRAME_BYTES - at % FRAME_BYTES;
        let length = match random.below(5) {
            0 => 3,
            1 => 4,
            _ => 5 + random.below(LONGEST_MATCH - 4),
        }
        .min(left_in_the_frame);
        let step = if at == 0 || length < 3 || random.below(10) < literals_in_ten {
            QuantumStep::Literal(random.byte())
        } else {
            let farthest = farthest_offset(length, window_bits).min(at);
            QuantumStep::Match {
                offset: 1 + random.below(farthest),
                length,
            }
        };
        at += step.length();
        steps.push(step);
    }
    steps
}

struct AskedFor {
    step_ends: Vec<usize>,
    window: usize,
    decoded: usize,
    written: usize,
    lost: bool,
}

impl AskedFor {
    fn new(steps: &[QuantumStep], window: usize) -> Self {
        let mut end = 0;
        Self {
            step_ends: steps
                .iter()
                .map(|step| {
                    end += step.length();
                    end
                })
                .collect(),
            window,
            decoded: 0,
            written: 0,
            lost: false,
        }
    }

    fn write(&mut self, count: usize) {
        let mut left = count;
        if self.lost {
            return;
        }
        let ready = left.min(self.decoded - self.written);
        self.written += ready;
        left -= ready;
        while self.decoded - self.written < left {
            let window_end = (self.decoded / self.window + 1) * self.window;
            let wanted_end = window_end.min(self.written + left);
            while self.decoded < wanted_end {
                let next = self.step_ends.partition_point(|&end| end <= self.decoded);
                self.decoded = self.step_ends[next];
                if self.decoded > window_end {
                    if window_end - self.written > left {
                        self.lost = true;
                        return;
                    }
                    left -= window_end - self.written;
                    self.written = window_end;
                }
            }
            if self.decoded == window_end && self.decoded - self.written < left {
                left -= self.decoded - self.written;
                self.written = self.decoded;
            }
        }
        self.written += left;
    }
}

fn written_for_each(
    steps: &[QuantumStep],
    window: usize,
    files: &[Listed],
) -> Vec<std::ops::Range<usize>> {
    let mut asked = AskedFor::new(steps, window);
    files
        .iter()
        .map(|file| {
            if file.offset < asked.written {
                asked = AskedFor::new(steps, window);
            }
            asked.write(file.offset - asked.written);
            let from = asked.written;
            if from == file.offset {
                asked.write(file.length);
            }
            from..asked.written
        })
        .collect()
}

#[test]
fn files_of_any_order_and_window_hold_what_a_decoder_writing_window_by_window_hands_on() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut lost = 0usize;
    for seed in 0..RANDOM_FOLDERS {
        let mut random = Random::from(seed);
        let window_bits = 10 + u32::try_from(random.below(12)).unwrap();
        let length = 1 + random.below(if seed % 8 == 0 { 100_000 } else { 9_000 });
        let steps = random_steps(&mut random, window_bits, length);
        let contents = quantum_decoded(&steps);
        let files: Vec<Listed> = (0..=random.below(8))
            .map(|_| {
                let offset = random.below(contents.len());
                let longest = (contents.len() - offset).min([300, 5_000, 100_000][random.below(3)]);
                listed(offset, random.below(longest + 1))
            })
            .collect();
        let cabinet = cabinet_of(
            window_bits,
            &[quantum_frames(&steps, window_bits).unwrap()],
            &files,
        );
        let expected = written_for_each(&steps, 1 << window_bits, &files);

        for history in [HISTORY_FOR_EVERY_WINDOW, NO_HISTORY] {
            let decoded = files_of(&cabinet, history);

            assert_eq!(decoded.len(), files.len());
            for ((file, written), listed) in decoded.iter().zip(&expected).zip(&files) {
                assert!(
                    file.bytes == contents[written.clone()],
                    "seed {seed}, window 2^{window_bits}, {listed:?}: {} bytes, not {written:?}",
                    file.bytes.len()
                );
                let whole = written.len() == listed.length;
                assert_eq!(
                    file.is_named_damaged(),
                    !whole,
                    "seed {seed}, window 2^{window_bits}, {listed:?}: {written:?} written"
                );
                lost += usize::from(!whole);
            }
        }
    }
    assert!(lost > 20, "only {lost} files lost bytes to a window's end");
}

#[test]
fn a_file_cut_to_the_largest_file_holds_the_start_of_what_it_holds_uncut() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for seed in 0..200 {
        let mut random = Random::from(seed);
        let window_bits = 10 + u32::try_from(random.below(12)).unwrap();
        let steps = random_steps(&mut random, window_bits, 20_000);
        let frames = quantum_frames(&steps, window_bits).unwrap();
        let files: Vec<Listed> = (0..6)
            .map(|_| {
                let offset = random.below(20_000);
                listed(offset, random.below(20_000 - offset))
            })
            .collect();
        let cabinet = cabinet_of(window_bits, &[frames], &files);
        let largest = 1 + random.below(9_000);
        let uncut = files_of(&cabinet, HISTORY_FOR_EVERY_WINDOW);

        let cut = files_within(
            &cabinet,
            WorkMeter::unlimited(),
            HISTORY_FOR_EVERY_WINDOW,
            Some(u64::try_from(largest).unwrap()),
        )
        .unwrap();

        for ((cut, uncut), listed) in cut.iter().zip(&uncut).zip(&files) {
            assert!(
                cut.bytes == uncut.bytes[..uncut.bytes.len().min(largest)],
                "seed {seed}, window 2^{window_bits}, {listed:?} cut to {largest}: {} bytes of {}",
                cut.bytes.len(),
                uncut.bytes.len()
            );
        }
    }
}

#[test]
fn a_cabinet_cut_or_changed_anywhere_never_shortens_a_file_without_naming_it() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut random = Random::from(3);
    for window_bits in [10, 13, 17] {
        let steps = random_steps(&mut random, window_bits, 40_000);
        let contents = quantum_decoded(&steps);
        let files = [listed(0, 700), listed(700, contents.len() - 700)];
        let frames = quantum_frames(&steps, window_bits).unwrap();
        let data_at = 36 + 8 + 18 * files.len();
        let cabinet = cabinet_of(window_bits, &[frames], &files);
        let whole = files_of(&cabinet, HISTORY_FOR_EVERY_WINDOW);
        assert!(whole.iter().all(|file| file.reached.is_empty()));

        for kept in (data_at..cabinet.len()).step_by(cabinet.len() / 150) {
            for (file, uncut) in files_of(&cabinet[..kept], HISTORY_FOR_EVERY_WINDOW)
                .iter()
                .zip(&whole)
            {
                assert!(
                    uncut.bytes.starts_with(&file.bytes)
                        && (file.bytes == uncut.bytes || file.is_named_damaged()),
                    "window 2^{window_bits}, cut to {kept}: {} of {} bytes",
                    file.bytes.len(),
                    uncut.bytes.len()
                );
            }
        }
        for _ in 0..300 {
            let mut changed = cabinet.clone();
            let at = data_at + random.below(cabinet.len() - data_at);
            changed[at] ^= 1 + random.byte() % 255;
            for (file, listed) in files_of(&changed, HISTORY_FOR_EVERY_WINDOW)
                .iter()
                .zip(&files)
            {
                assert!(
                    file.bytes.len() == listed.length || file.is_named_damaged(),
                    "window 2^{window_bits}, byte {at} changed: {} of {} bytes",
                    file.bytes.len(),
                    listed.length
                );
            }
        }
    }
}

fn literals(count: usize) -> Vec<QuantumStep> {
    let mut random = Random::from(11);
    (0..count)
        .map(|_| QuantumStep::Literal(random.byte()))
        .collect()
}

#[test]
fn every_symbol_is_charged_before_it_is_decoded_so_a_folder_ends_within_the_work_budget() {
    const UNITS_FOR_A_LITERAL_AT_LEAST: u64 = 20;
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cabinet_of_literals = |count: usize| {
        let frames = quantum_frames(&literals(count), 21).unwrap();
        cabinet_of(21, &[frames], &[listed(0, count)])
    };
    let spent_on = |count: usize| {
        let work = WorkMeter::unlimited();
        files_within(
            &cabinet_of_literals(count),
            work.clone(),
            HISTORY_FOR_EVERY_WINDOW,
            None,
        )
        .unwrap();
        work.spent()
    };
    let (some, twice_as_many) = (spent_on(20_000), spent_on(40_000));
    assert!(
        twice_as_many - some >= 20_000 * UNITS_FOR_A_LITERAL_AT_LEAST,
        "20,000 more literals were charged {} units",
        twice_as_many - some
    );
    let budget = WorkMeter::allowing(some / 2);
    let ended = files_within(
        &cabinet_of_literals(20_000),
        budget.clone(),
        HISTORY_FOR_EVERY_WINDOW,
        None,
    );
    assert!(
        matches!(ended, Err(ModuleError::Input(InputError::WorkSpent))),
        "half the work ended in {ended:?}"
    );
}

#[test]
fn every_decoder_started_and_every_folder_decoded_again_is_charged() {
    const UNITS_FOR_A_START_AT_LEAST: u64 = 300;
    const SWITCHES: usize = 1_000;
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = quantum_frames(&literals(2_000), 10).unwrap();
    let folders = [frames.clone(), frames];
    let spent_on = |files: &[Listed]| {
        let work = WorkMeter::unlimited();
        files_within(
            &cabinet_of(10, &folders, files),
            work.clone(),
            HISTORY_FOR_EVERY_WINDOW,
            None,
        )
        .unwrap();
        work.spent()
    };
    let switching: Vec<Listed> = (0..SWITCHES)
        .map(|switch| Listed {
            folder: u16::from(switch % 2 == 1),
            offset: 0,
            length: 1,
        })
        .collect();
    let started = spent_on(&switching);
    assert!(
        started >= UNITS_FOR_A_START_AT_LEAST * u64::try_from(SWITCHES).unwrap(),
        "{SWITCHES} decoders were charged {started} units"
    );

    let backwards = |count: usize| -> Vec<Listed> {
        (0..count)
            .map(|file| listed(1_900 - 10 * file, 5))
            .collect()
    };
    let one = spent_on(&backwards(1));
    let many = spent_on(&backwards(20));
    assert!(
        many >= 15 * one,
        "twenty files, each before the last, were charged {many} units and one {one}"
    );
}

#[test]
fn a_folder_holds_its_window_and_its_files_and_little_else_while_it_is_decoded() {
    const HELD_BESIDE_THEM: usize = 128 * 1024;
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for window_bits in QUANTUM_WINDOW_BITS {
        let mut steps = literals(1_000);
        steps.extend((0..20 * FRAME_BYTES / 250).map(|_| QuantumStep::Match {
            offset: 900,
            length: 125,
        }));
        let length = quantum_decoded(&steps).len();
        let mut at = 0;
        steps.retain_mut(|step| {
            let left = FRAME_BYTES - at % FRAME_BYTES;
            if step.length() > left {
                *step = QuantumStep::Literal(0);
            }
            at += step.length();
            true
        });
        let decoded = quantum_decoded(&steps).len().min(length);
        let frames = quantum_frames(&steps, window_bits).unwrap();
        let cabinet = cabinet_of(window_bits, &[frames], &[listed(0, decoded)]);
        let window = 1usize << window_bits;

        let before = ALLOCATOR.allocated();
        ALLOCATOR
            .set_limit(before + 2 * cabinet.len() + 4 * decoded + 2 * window + HELD_BESIDE_THEM)
            .unwrap();
        let files = files_of(&cabinet, HISTORY_FOR_EVERY_WINDOW);
        ALLOCATOR.set_limit(usize::MAX).unwrap();

        assert_eq!(files[0].bytes.len(), decoded, "window 2^{window_bits}");
    }
}
