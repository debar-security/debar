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
    PartBytes, ProducedBytesHeld, Production, Reached, Room, SolidBlocksKept, StoreError,
    StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::{DecodingWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use quantum_compression::{
    FRAME_BYTES, LONGEST_MATCH, QUANTUM_WINDOW_BITS, QuantumMatches, QuantumSettings, QuantumStep,
    farthest_offset, quantum_decoded, quantum_frames, quantum_steps,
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
        self.names(Limit::DamagedStructure)
    }

    fn names(&self, limit: Limit) -> bool {
        self.reached.contains(&Reached::Silently(limit))
    }
}

#[derive(Debug, Clone, Copy)]
struct Bounds {
    history: u64,
    largest_file: Option<u64>,
    solid_blocks: Option<u64>,
}

const AMPLE: Bounds = Bounds {
    history: HISTORY_FOR_EVERY_WINDOW,
    largest_file: None,
    solid_blocks: None,
};

fn files_within(cabinet: &[u8], work: WorkMeter, bounds: Bounds) -> Result<Vec<File>, ModuleError> {
    let held = ProducedBytesHeld::default();
    let solid_blocks = SolidBlocksKept::within(bounds.solid_blocks);
    let within = || {
        context(&held, bounds.history, bounds.largest_file)
            .keeping_solid_blocks_within(&solid_blocks)
    };
    let mut opening = within();
    let mut outputs = CABINET_ARCHIVES.open(Object::held(cabinet.to_vec(), work), &mut opening)?;
    let mut files: Vec<File> = Vec::new();
    loop {
        let mut walking = within();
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
    files_within(cabinet, WorkMeter::unlimited(), Bounds { history, ..AMPLE }).unwrap()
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
    cabinet_declaring(window_bits, folders, files, |_| FRAME_BYTES)
}

fn cabinet_declaring(
    window_bits: u32,
    folders: &[Vec<Vec<u8>>],
    files: &[Listed],
    decoded_length: impl Fn(usize) -> usize,
) -> Vec<u8> {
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
    for (index, block) in folders.iter().flatten().enumerate() {
        cabinet.extend_from_slice(&[0; 4]);
        cabinet.extend_from_slice(&u16::try_from(block.len()).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&u16::try_from(decoded_length(index)).unwrap().to_le_bytes());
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
    overruns_at: usize,
    window: usize,
    decoded: usize,
    written: usize,
    lost: bool,
}

impl AskedFor {
    fn new(steps: &[QuantumStep], window: usize) -> Self {
        let mut end = 0;
        let mut overruns_at = usize::MAX;
        for step in steps {
            if step.length() > FRAME_BYTES - end % FRAME_BYTES {
                overruns_at = end;
                break;
            }
            end += step.length();
        }
        end = 0;
        Self {
            overruns_at,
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
                let overruns = self.decoded == self.overruns_at;
                self.decoded = self.step_ends[next];
                if self.decoded > window_end {
                    if window_end - self.written > left {
                        self.lost = true;
                        return;
                    }
                    left -= window_end - self.written;
                    self.written = window_end;
                }
                if overruns {
                    self.lost = true;
                    return;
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
            if file.length == 0 {
                return file.offset..file.offset;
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

fn end_past_the_frame(random: &mut Random, steps: &mut Vec<QuantumStep>) {
    let decoded = quantum_decoded(steps).len();
    let left = FRAME_BYTES - decoded % FRAME_BYTES;
    let short = 1 + random.below(LONGEST_MATCH - 1);
    let filled = left.saturating_sub(short);
    steps.extend((0..filled / 200).map(|_| QuantumStep::Match {
        offset: 1,
        length: 200,
    }));
    steps.extend((0..filled % 200).map(|_| QuantumStep::Literal(random.byte())));
    steps.push(QuantumStep::Match {
        offset: 1,
        length: LONGEST_MATCH,
    });
}

fn at_an_edge_or_anywhere(
    random: &mut Random,
    steps: &[QuantumStep],
    window_bits: u32,
    length: usize,
) -> usize {
    let window = 1usize << window_bits;
    let edge = match random.below(5) {
        4 => length - steps[steps.len() - 1].length(),
        0 => window * random.below(1 + length / window),
        1 => {
            let steps_before = random.below(steps.len() + 1);
            steps[..steps_before].iter().map(|step| step.length()).sum()
        }
        2 => FRAME_BYTES * random.below(1 + length / FRAME_BYTES),
        _ => random.below(length + 1),
    };
    edge.min(length)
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
        let mut steps = random_steps(&mut random, window_bits, length);
        if seed % 3 == 0 {
            end_past_the_frame(&mut random, &mut steps);
        }
        let contents = quantum_decoded(&steps);
        let files: Vec<Listed> = (0..=random.below(8))
            .map(|_| {
                let offset =
                    at_an_edge_or_anywhere(&mut random, &steps, window_bits, contents.len());
                let longest = [300, 5_000, 100_000][random.below(3)];
                let end = match random.below(4) {
                    0 => offset,
                    1 => at_an_edge_or_anywhere(&mut random, &steps, window_bits, contents.len()),
                    _ => offset + random.below(longest),
                };
                listed(offset, end.clamp(offset, contents.len()) - offset)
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
        let mut steps = random_steps(&mut random, window_bits, 20_000);
        if seed % 2 == 0 {
            end_past_the_frame(&mut random, &mut steps);
        }
        let folder_end = quantum_decoded(&steps).len();
        let mut frames = quantum_frames(&steps, window_bits).unwrap();
        if seed % 4 == 1 {
            let last = frames.last_mut().unwrap();
            last.truncate(last.len() - random.below(last.len() / 2));
        }
        let files: Vec<Listed> = (0..6)
            .map(|_| {
                let offset = if random.below(3) == 0 {
                    folder_end - 1 - random.below(folder_end.min(9_000))
                } else {
                    random.below(folder_end)
                };
                listed(offset, random.below(folder_end - offset + 1))
            })
            .collect();
        let cabinet = cabinet_of(window_bits, &[frames], &files);
        let largest = 1 + random.below(9_000);
        let uncut = files_of(&cabinet, HISTORY_FOR_EVERY_WINDOW);

        let cut = files_within(
            &cabinet,
            WorkMeter::unlimited(),
            Bounds {
                largest_file: Some(u64::try_from(largest).unwrap()),
                ..AMPLE
            },
        )
        .unwrap();

        for ((cut, uncut), listed) in cut.iter().zip(&uncut).zip(&files) {
            assert_eq!(
                cut.names(Limit::LargestFile),
                listed.length > largest && cut.bytes.len() == largest,
                "seed {seed}, window 2^{window_bits}, {listed:?} cut to {largest}: {:?}",
                cut.reached
            );
            assert!(
                cut.bytes.len() == listed.length.min(largest) || cut.is_named_damaged(),
                "seed {seed}, window 2^{window_bits}, {listed:?} cut to {largest}: {:?}",
                cut.reached
            );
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
        files_within(&cabinet_of_literals(count), work.clone(), AMPLE).unwrap();
        work.spent()
    };
    let (some, twice_as_many) = (spent_on(20_000), spent_on(40_000));
    assert!(
        twice_as_many - some >= 20_000 * UNITS_FOR_A_LITERAL_AT_LEAST,
        "20,000 more literals were charged {} units",
        twice_as_many - some
    );
    let budget = WorkMeter::allowing(some / 2);
    let ended = files_within(&cabinet_of_literals(20_000), budget.clone(), AMPLE);
    assert!(
        matches!(ended, Err(ModuleError::Input(InputError::WorkSpent))),
        "half the work ended in {ended:?}"
    );
}

#[test]
fn opening_a_folder_is_charged() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let price = WorkMeter::unlimited();
    price.charge_decoding(DecodingWork::QuantumFolderOpened);
    let frames = quantum_frames(&literals(1), 10).unwrap();
    let spent_on = |folders: usize| {
        let files: Vec<Listed> = (0..folders)
            .map(|folder| Listed {
                folder: u16::try_from(folder).unwrap(),
                ..listed(0, 1)
            })
            .collect();
        let work = WorkMeter::unlimited();
        let cabinet = cabinet_of(10, &vec![frames.clone(); folders], &files);
        files_within(&cabinet, work.clone(), AMPLE).unwrap();
        work.spent()
    };
    let (one, eleven) = (spent_on(1), spent_on(11));
    assert!(
        eleven - one >= 10 * price.spent(),
        "one folder was charged {one}, eleven {eleven}"
    );
}

#[test]
fn a_file_joined_from_the_bytes_of_others_is_charged_for_each_of_them() {
    const FILES: usize = 1_000;
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = [quantum_frames(&literals(FILES), 21).unwrap()];
    let spent_on = |files: &[Listed]| {
        let work = WorkMeter::unlimited();
        files_within(&cabinet_of(21, &frames, files), work.clone(), AMPLE).unwrap();
        work.spent()
    };
    let whole = listed(0, FILES);
    let ones = || (0..FILES).map(|file| listed(file, 1));
    let of_one_piece = spent_on(&[whole, whole]) - spent_on(&[whole]);
    let of_many = spent_on(&ones().chain([whole]).collect::<Vec<_>>())
        - spent_on(&ones().collect::<Vec<_>>());
    let least = of_one_piece + 10 * u64::try_from(FILES).unwrap();
    assert!(
        of_many >= least,
        "a file of {FILES} pieces was charged {of_many}, of one {of_one_piece}"
    );
}

#[test]
fn every_decoder_started_and_every_folder_decoded_again_is_charged() {
    const UNITS_FOR_A_START_AT_LEAST: u64 = 300;
    const SWITCHES: usize = 1_000;
    const RESTARTS: usize = 50;
    const UNITS_FOR_A_LITERAL_AT_LEAST: usize = 22;
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = quantum_frames(&literals(2_000), 10).unwrap();
    let folders = [frames.clone(), frames];
    let spent_on = |files: &[Listed]| {
        let work = WorkMeter::unlimited();
        files_within(&cabinet_of(10, &folders, files), work.clone(), AMPLE).unwrap();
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

    let one_after_another: Vec<Listed> = (0..RESTARTS).map(|file| listed(file, 1)).collect();
    let restarted = WorkMeter::unlimited();
    files_within(
        &cabinet_of(
            21,
            &[quantum_frames(&literals(RESTARTS), 21).unwrap()],
            &one_after_another,
        ),
        restarted.clone(),
        Bounds {
            history: NO_HISTORY,
            ..AMPLE
        },
    )
    .unwrap();
    let decoded = (1..=RESTARTS).sum::<usize>();
    let least = u64::try_from(decoded * UNITS_FOR_A_LITERAL_AT_LEAST).unwrap()
        + UNITS_FOR_A_START_AT_LEAST * u64::try_from(RESTARTS).unwrap();
    assert!(
        restarted.spent() >= least,
        "{RESTARTS} restarts were charged {} units, not {least}",
        restarted.spent()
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

fn text(length: usize) -> Vec<u8> {
    let mut random = Random::from(5);
    let mut text = Vec::with_capacity(length + 16);
    while text.len() < length {
        text.extend_from_slice(
            format!("word{} is{} ", random.below(900), random.below(30)).as_bytes(),
        );
    }
    text.truncate(length);
    text
}

#[test]
fn data_passed_over_at_the_end_of_a_frame_is_named_and_padding_is_not() {
    const FIRST_FRAME: Listed = listed(0, FRAME_BYTES);
    const OVER_TWO_FRAMES: Listed = listed(20_000, 30_000);
    const AFTER_THE_FIRST_FRAME: Listed = listed(FRAME_BYTES, 9_000);
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let contents = text(100_000);
    let files = [FIRST_FRAME, OVER_TWO_FRAMES, AFTER_THE_FIRST_FRAME];
    for window_bits in QUANTUM_WINDOW_BITS {
        let steps = quantum_steps(
            &contents,
            QuantumSettings {
                window_bits,
                matches: QuantumMatches::WithinTheWindow,
            },
        );
        let frames = quantum_frames(&steps, window_bits).unwrap();
        for padding in [0, 1, 4, 5_000] {
            let mut padded = frames.clone();
            for frame in &mut padded {
                frame.resize(frame.len() + padding, 0);
            }
            let decoded = files_of(
                &cabinet_of(window_bits, &[padded], &files),
                HISTORY_FOR_EVERY_WINDOW,
            );
            for (file, listed) in decoded.iter().zip(&files) {
                assert!(
                    file.bytes == contents[listed.offset..listed.offset + listed.length],
                    "window 2^{window_bits}, {padding} bytes of padding, {listed:?}"
                );
                assert_eq!(
                    file.reached,
                    [],
                    "window 2^{window_bits}, {padding} bytes of padding"
                );
            }
        }

        let mut in_one_block = frames.concat();
        in_one_block.truncate(usize::from(u16::MAX));
        let mut marked_as_data = frames.clone();
        marked_as_data[0].push(0xff);
        marked_as_data[0].extend_from_slice(&frames[1]);
        marked_as_data.remove(1);
        let one_byte_more = |byte: u8| {
            let mut frames = frames.clone();
            frames[0].extend_from_slice(&[0, byte, 0]);
            frames
        };
        for (change, blocks) in [
            ("the frames in one block", vec![in_one_block]),
            ("two frames in one block, 0xff between them", marked_as_data),
            ("a byte more than padding", one_byte_more(1)),
            ("a byte 0xff more", one_byte_more(0xff)),
        ] {
            let decoded = files_of(
                &cabinet_of(window_bits, &[blocks], &files),
                HISTORY_FOR_EVERY_WINDOW,
            );
            assert_eq!(decoded[0].reached, [], "window 2^{window_bits}, {change}");
            assert!(decoded[0].bytes == contents[..FRAME_BYTES]);
            for file in &decoded[1..] {
                assert!(file.is_named_damaged(), "window 2^{window_bits}, {change}");
            }
        }
        for missing in 1..=4 {
            let mut short = frames.clone();
            for frame in &mut short[..2] {
                frame.truncate(frame.len() - missing);
            }
            for (file, listed) in files_of(
                &cabinet_of(window_bits, &[short], &files),
                HISTORY_FOR_EVERY_WINDOW,
            )
            .iter()
            .zip(&files)
            {
                assert!(
                    file.is_named_damaged()
                        || file.bytes == contents[listed.offset..listed.offset + listed.length],
                    "window 2^{window_bits}, blocks {missing} bytes short, {listed:?}"
                );
            }
        }
    }
}

#[test]
fn a_file_past_the_solid_blocks_kept_names_that_bound_whatever_failed_after_it() {
    const KEPT: usize = 10_000;
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for window_bits in QUANTUM_WINDOW_BITS {
        let mut random = Random::from(u64::from(window_bits));
        let mut steps = literals(20_000);
        end_past_the_frame(&mut random, &mut steps);
        let contents = quantum_decoded(&steps);
        let files = [
            listed(0, 4_000),
            listed(4_000, 5_000),
            listed(9_000, contents.len() - 9_000),
            listed(12_000, 3_000),
            listed(100, 900),
        ];
        let cabinet = cabinet_of(
            window_bits,
            &[quantum_frames(&steps, window_bits).unwrap()],
            &files,
        );

        let decoded = files_within(
            &cabinet,
            WorkMeter::unlimited(),
            Bounds {
                solid_blocks: Some(u64::try_from(KEPT).unwrap()),
                ..AMPLE
            },
        )
        .unwrap();

        for (file, listed) in decoded.iter().zip(&files) {
            let end = listed.offset + listed.length;
            if end > KEPT {
                assert_eq!(file.bytes, [], "window 2^{window_bits}, {listed:?}");
                assert_eq!(
                    file.reached,
                    [Reached::Silently(Limit::LargestSolidBlocks)],
                    "window 2^{window_bits}, {listed:?}"
                );
            } else {
                assert!(file.bytes == contents[listed.offset..end]);
                assert_eq!(file.reached, [], "window 2^{window_bits}, {listed:?}");
            }
        }
    }
}

#[test]
fn a_window_past_the_decoder_memory_is_not_held_between_files() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = quantum_frames(&literals(20_000), 21).unwrap();
    let files: Vec<Listed> = (0..20).map(|file| listed(1_000 * file, 1_000)).collect();
    let cabinet = cabinet_of(21, &[frames], &files);
    let spent_holding = |history: u64| {
        let work = WorkMeter::unlimited();
        files_within(&cabinet, work.clone(), Bounds { history, ..AMPLE }).unwrap();
        work.spent()
    };
    let window = 2 * 1024 * 1024;
    assert!(spent_holding(window - 1) >= 5 * spent_holding(window));
}

#[test]
fn a_symbol_decoded_from_bits_the_file_lacks_is_named_and_one_that_needs_none_is_not() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut wrong, mut right) = (0, 0);
    for seed in 0..3_000 {
        let mut random = Random::from(seed);
        let window_bits = 10 + u32::try_from(random.below(12)).unwrap();
        let length = 1 + random.below(400);
        let steps = if seed % 5 == 0 {
            let mut steps = vec![QuantumStep::Literal(0); 8 * length];
            steps.push(QuantumStep::Literal(random.byte()));
            steps
        } else {
            random_steps(&mut random, window_bits, length)
        };
        let contents = quantum_decoded(&steps);
        let mut frames = quantum_frames(&steps, window_bits).unwrap();
        if seed % 2 == 0 {
            frames.push((0..200).map(|_| random.byte()).collect());
        }
        let missing = 1 + random.below(4);
        let kept = frames[0].len().saturating_sub(missing);
        frames[0].truncate(kept);
        let files = [listed(0, contents.len())];

        let decoded = files_of(
            &cabinet_of(window_bits, &[frames], &files),
            HISTORY_FOR_EVERY_WINDOW,
        );

        if decoded[0].bytes != contents {
            wrong += 1;
            assert!(
                decoded[0].is_named_damaged(),
                "seed {seed}, window 2^{window_bits}, {missing} bytes short"
            );
        } else if !decoded[0].is_named_damaged() {
            right += 1;
        }
    }
    assert!(wrong > 1_000 && right > 400, "{wrong} wrong, {right} right");
}

#[test]
fn a_folder_a_few_bytes_short_ends_where_the_input_runs_out() {
    const LENGTH_SEED_MISSING_HANDED_ON_AND_NAMED: [(usize, u64, usize, usize, bool); 16] = [
        (2048, 2, 0, 2072, false),
        (2048, 2, 1, 1024, true),
        (2048, 2, 2, 1024, true),
        (2048, 2, 3, 1024, true),
        (2048, 4, 0, 2109, false),
        (2048, 4, 1, 1024, true),
        (2048, 4, 2, 1024, true),
        (2048, 4, 3, 1024, true),
        (32768, 0, 0, 32768, false),
        (32768, 0, 1, 31744, true),
        (32768, 0, 2, 31744, true),
        (32768, 0, 3, 31744, true),
        (32768, 1, 0, 32768, false),
        (32768, 1, 1, 31744, true),
        (32768, 1, 2, 31744, true),
        (32768, 1, 3, 31744, true),
    ];
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (length, seed, missing, handed_on, named) in LENGTH_SEED_MISSING_HANDED_ON_AND_NAMED {
        let steps = random_steps(&mut Random::from(seed), 10, length);
        let contents = quantum_decoded(&steps);
        let mut frames = quantum_frames(&steps, 10).unwrap();
        let last = frames.last_mut().unwrap();
        last.truncate(last.len() - missing);
        let cabinet = cabinet_of(10, &[frames], &[listed(0, contents.len())]);

        let files = files_of(&cabinet, HISTORY_FOR_EVERY_WINDOW);

        assert_eq!(
            (files[0].bytes.len(), files[0].is_named_damaged()),
            (handed_on, named),
            "{length} bytes of seed {seed}, {missing} bytes short"
        );
    }
}

#[test]
fn copied_bytes_passed_over_bytes_and_blocks_are_charged() {
    const BYTES_COPIED_FOR_A_UNIT_AT_MOST: usize = 256;
    const UNITS_FOR_A_BYTE_PASSED_OVER_AT_LEAST: usize = 2;
    const UNITS_FOR_A_BLOCK_AT_LEAST: usize = 8;
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let spent_on = |blocks: Vec<Vec<u8>>, length: usize| {
        let work = WorkMeter::unlimited();
        files_within(
            &cabinet_of(10, &[blocks], &[listed(0, length)]),
            work.clone(),
            AMPLE,
        )
        .unwrap();
        usize::try_from(work.spent()).unwrap()
    };
    let matches_of = |length: usize| {
        let mut steps = vec![QuantumStep::Literal(7)];
        steps.extend((0..100).map(|_| QuantumStep::Match { offset: 1, length }));
        spent_on(quantum_frames(&steps, 10).unwrap(), 1 + 100 * length)
    };
    let (short, long) = (matches_of(5), matches_of(250));
    assert!(
        long - short >= 100 * 245 / BYTES_COPIED_FOR_A_UNIT_AT_MOST,
        "{short} and {long}"
    );
    let frames = quantum_frames(&literals(FRAME_BYTES + 100), 10).unwrap();
    let padded_with = |padding: usize| {
        let mut frames = frames.clone();
        let padded = frames[0].len() + padding;
        frames[0].resize(padded, 0);
        spent_on(frames, FRAME_BYTES + 100)
    };
    let (bare, padded) = (padded_with(0), padded_with(20_000));
    assert!(
        padded - bare >= 20_000 * UNITS_FOR_A_BYTE_PASSED_OVER_AT_LEAST,
        "{bare} and {padded}"
    );
    let empty_blocks = |count: usize| spent_on(vec![Vec::new(); count], 60_000);
    let (some, more) = (empty_blocks(1_000), empty_blocks(2_000));
    assert!(
        more - some >= 1_000 * UNITS_FOR_A_BLOCK_AT_LEAST,
        "{some} and {more}"
    );
}

#[test]
fn a_block_of_zero_bytes_passed_over_is_named_though_the_frame_after_it_decodes() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let files = [listed(0, FRAME_BYTES), listed(FRAME_BYTES, 300)];
    let mut passed_over = 0;
    for seed in 0..60 {
        let mut random = Random::from(seed);
        let steps: Vec<QuantumStep> = (0..FRAME_BYTES + 300)
            .map(|_| QuantumStep::Literal(random.byte()))
            .collect();
        let contents = quantum_decoded(&steps);
        let mut blocks = quantum_frames(&steps, 10).unwrap();
        let first = blocks[0].len();
        blocks[0].truncate(first - 1);
        blocks.insert(1, vec![0; 100]);

        let decoded = files_of(&cabinet_of(10, &[blocks], &files), HISTORY_FOR_EVERY_WINDOW);

        if decoded[0].reached.is_empty() && decoded[1].bytes == contents[FRAME_BYTES..] {
            passed_over += 1;
            assert!(decoded[1].is_named_damaged(), "seed {seed}");
        }
    }
    assert!(passed_over > 0);
}

#[test]
fn bytes_decoded_past_the_length_their_data_block_declares_are_named() {
    const LAST: usize = 500;
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let contents = text(2 * FRAME_BYTES + LAST);
    let files = [
        listed(0, 911),
        listed(900, 12),
        listed(911, 5_000),
        listed(FRAME_BYTES, 20_000),
        listed(2 * FRAME_BYTES, LAST),
    ];
    for window_bits in QUANTUM_WINDOW_BITS {
        let steps = quantum_steps(
            &contents,
            QuantumSettings {
                window_bits,
                matches: QuantumMatches::None,
            },
        );
        let frames = quantum_frames(&steps, window_bits).unwrap();
        for (declared, named) in [
            ([FRAME_BYTES, FRAME_BYTES, LAST], [false; 5]),
            ([911, FRAME_BYTES, LAST], [false, true, true, true, true]),
            (
                [65_535, FRAME_BYTES, LAST],
                [false, false, false, true, true],
            ),
            (
                [FRAME_BYTES + 1, FRAME_BYTES, LAST],
                [false, false, false, true, true],
            ),
            (
                [FRAME_BYTES, 19_999, LAST],
                [false, false, false, true, true],
            ),
            (
                [FRAME_BYTES, 20_000, LAST],
                [false, false, false, false, true],
            ),
            (
                [FRAME_BYTES, FRAME_BYTES, LAST - 1],
                [false, false, false, false, true],
            ),
        ] {
            let cabinet = cabinet_declaring(
                window_bits,
                std::slice::from_ref(&frames),
                &files,
                |block| declared[block],
            );
            for history in [HISTORY_FOR_EVERY_WINDOW, NO_HISTORY] {
                let decoded = files_of(&cabinet, history);
                assert_eq!(
                    decoded
                        .iter()
                        .map(File::is_named_damaged)
                        .collect::<Vec<_>>(),
                    named,
                    "window 2^{window_bits}, blocks declaring {declared:?}"
                );
                for (file, listed) in decoded.iter().zip(&files) {
                    assert!(file.bytes == contents[listed.offset..listed.offset + listed.length]);
                }
            }
        }
    }
}

#[test]
fn a_model_halved_or_sorted_is_charged_for_its_symbols() {
    const LONGEST: usize = 1_300;
    const UNITS_TO_HALVE_AT_LEAST: u64 = 15;
    const UNITS_TO_SORT_AT_LEAST: u64 = 500;
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = quantum_frames(&vec![QuantumStep::Literal(7); LONGEST], 15).unwrap();
    let spent: Vec<u64> = (1..=LONGEST)
        .map(|length| {
            let work = WorkMeter::unlimited();
            let cabinet = cabinet_of(15, std::slice::from_ref(&frames), &[listed(0, length)]);
            files_within(&cabinet, work.clone(), AMPLE).unwrap();
            work.spent()
        })
        .collect();
    let for_each_literal: Vec<u64> = spent.windows(2).map(|pair| pair[1] - pair[0]).collect();
    let ordinary = *for_each_literal.iter().min().unwrap();
    let over = |units: u64| {
        for_each_literal
            .iter()
            .filter(|charged| **charged >= ordinary + units)
            .count()
    };
    assert_eq!(
        (over(UNITS_TO_HALVE_AT_LEAST), over(UNITS_TO_SORT_AT_LEAST)),
        (4, 1)
    );
}
