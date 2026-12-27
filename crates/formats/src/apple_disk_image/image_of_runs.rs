use std::cell::{Cell, RefCell};

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, WhereItLies};
use crate::apple_disk_image::block_table::{BlockTable, Holding, Run};
use crate::apple_disk_image::partition_checksum::PartitionChecksum;
use crate::apple_disk_image::run_decoder::RunDecoder;
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::decoder_history::DecoderMemory;
use crate::decoding::Decoding;
use crate::limits::Limit;
use crate::module::ObjectWindow;
use crate::object::{Object, Regenerable};
use crate::zlib_stream::HELD_BY_A_ZLIB_STREAM_BYTES;

const PIECE_BYTES: usize = 16 * 1024;
const FEWEST_BYTES_AT_ONCE: usize = 512;
const LZFSE_STATE_BYTES: u64 = 1024 * 1024;
const ADC_STATE_BYTES: u64 = 0x1_0000;
const LZMA_STATE_BESIDE_ITS_OUTPUT: u64 = 1024 * 1024;
const LARGEST_RUN_KEPT: u64 = 1024 * 1024;
const MOST_RUNS_KEPT: usize = 2;
const BYTES_OF_RUNS_KEPT: u64 = 2 * LARGEST_RUN_KEPT;
const LARGEST_BZIP2_BLOCK: u64 = 900_000;
const BZIP2_STATE_BYTES_FOR_EACH_OF_A_BLOCK: u64 = 4;
const UNITS_FOR_A_RUN_FOUND: u64 = 8;
const BYTES_PASSED_OVER_FOR_A_UNIT: u64 = 8;
const RUN_BEING_READ: usize = 1;
const RUN_BEING_DECODED: usize = 1;

const fn runs_kept_beside(others: usize) -> usize {
    MOST_RUNS_KEPT.saturating_sub(others)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placed {
    pub run: Run,
    pub starts_at: u64,
    pub length: u64,
}

impl Placed {
    const fn end(&self) -> u64 {
        self.starts_at.saturating_add(self.length)
    }
}

pub struct ImageOfRuns<'o> {
    image: Object<'o>,
    runs: ChargedList<Placed>,
    length: u64,
    reading: RefCell<Option<Reading<'o>>>,
    kept: RefCell<Vec<RunKept>>,
    lies: Cell<Option<Box<WhereItLies>>>,
    state: ReadingState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadingState {
    pub most: u64,
    pub largest_decoder: u64,
}

impl ReadingState {
    pub const OF_WHAT_THE_REFERENCE_READS: Self = Self {
        most: LARGEST_BZIP2_BLOCK * BZIP2_STATE_BYTES_FOR_EACH_OF_A_BLOCK + BYTES_OF_RUNS_KEPT,
        largest_decoder: 0,
    };

    pub fn that_holds_both(self, other: Self) -> Self {
        Self {
            most: self.most.max(other.most),
            largest_decoder: self.largest_decoder.max(other.largest_decoder),
        }
    }
}

struct Reading<'o> {
    index: usize,
    at: u64,
    decoder: RunDecoder<'o>,
    recent: RecentBytes,
}

#[derive(Default)]
struct RecentBytes {
    bytes: Vec<u8>,
}

impl RecentBytes {
    fn follow_with(&mut self, decoded: &[u8]) {
        let most = usize::try_from(LARGEST_RUN_KEPT).unwrap_or(usize::MAX);
        let recent = decoded
            .get(decoded.len().saturating_sub(most)..)
            .unwrap_or_default();
        if self.bytes.len().saturating_add(recent.len()) > most {
            let still_kept = (most / 2).min(most.saturating_sub(recent.len()));
            self.bytes
                .drain(..self.bytes.len().saturating_sub(still_kept));
        }
        let length = self.bytes.len().saturating_add(recent.len());
        if length > self.bytes.capacity() {
            let capacity = length
                .max(self.bytes.capacity().saturating_mul(2))
                .min(most);
            self.bytes
                .reserve_exact(capacity.saturating_sub(self.bytes.len()));
        }
        self.bytes.extend_from_slice(recent);
    }

    fn copy_the_last(&self, back: u64, into: &mut [u8]) -> usize {
        let from = usize::try_from(back)
            .ok()
            .and_then(|back| self.bytes.len().checked_sub(back));
        let held = from
            .and_then(|from| self.bytes.get(from..))
            .unwrap_or_default();
        let copied = held.len().min(into.len());
        if let (Some(to), Some(from)) = (into.get_mut(..copied), held.get(..copied)) {
            to.copy_from_slice(from);
        }
        copied
    }
}

struct RunKept {
    index: usize,
    bytes: Vec<u8>,
}

pub struct Measured<'o> {
    pub image: ImageOfRuns<'o>,
    pub checksum: PartitionChecksum,
    pub damaged: bool,
    pub undecoded: bool,
}

pub fn image_of_the_runs<'o>(
    image: &Object<'o>,
    table: &mut BlockTable,
    data_fork_starts_at: u64,
    beyond: &mut ModuleContext,
    accounts: Option<&Accounts>,
) -> Result<Result<Measured<'o>, Limit>, InputError> {
    let mut lies = WhereItLies::noted_in(accounts);
    let mut measured = Measured {
        image: ImageOfRuns::of_runs(
            image,
            ChargedList::within(beyond.regenerated_reading()),
            0,
            ReadingState {
                most: 0,
                largest_decoder: beyond.decoder_memory().room_left(),
            },
        ),
        checksum: PartitionChecksum::of_nothing(),
        damaged: false,
        undecoded: false,
    };
    if let Err(limit) = beyond.admit_a_declared_size(end_declared(image, table)?) {
        return Ok(Err(limit));
    }
    let data_starts_at = data_fork_starts_at.saturating_add(table.data_starts_at);
    for run in table.runs.as_mut_slice() {
        image
            .work()
            .charge_within_the_budget(UNITS_FOR_A_RUN_FOUND)?;
        if run.holding == Holding::Nothing {
            continue;
        }
        let starts_at = measured.image.length.max(run.first_byte());
        let declared_end = starts_at.checked_add(run.bytes_declared());
        if let Err(limit) = beyond.admit_a_declared_size(declared_end) {
            return Ok(Err(limit));
        }
        measured.damaged |= run.first_byte() < measured.image.length;
        let offset = data_starts_at.saturating_add(run.offset);
        let present = image.length().saturating_sub(offset).min(run.length);
        let in_its_place = Placed {
            run: Run {
                offset: offset.min(image.length()),
                length: present,
                ..*run
            },
            starts_at,
            length: 0,
        };
        if run.holding.holds_data() {
            measured.damaged |= present < run.length;
        }
        let Some(opened) = measured.image.decoder_of(&in_its_place.run) else {
            measured.undecoded = true;
            continue;
        };
        let decoded = length_decoded(opened, &in_its_place, beyond, &mut measured.checksum, image)?;
        let (length, ending) = match decoded {
            Ok(decoded) => decoded,
            Err(limit) => return Ok(Err(limit)),
        };
        measured.damaged |= ending.decoding != Decoding::Ended || length > run.bytes_declared();
        if run.holding.holds_data() {
            if ending.decoding == Decoding::Ended {
                run.length = ending.taken;
            }
            lies.read_on_from(ObjectWindow {
                offset: in_its_place.run.offset,
                length: ending.taken,
            });
        }
        measured.image.state.most = measured.image.state.most.max(
            measured
                .image
                .state_of(&in_its_place.run)
                .saturating_add(BYTES_OF_RUNS_KEPT),
        );
        if !measured.image.runs.pushed(Placed {
            length,
            ..in_its_place
        }) {
            return Ok(Err(Limit::ExtraSize));
        }
        measured.image.length = starts_at
            .saturating_add(length)
            .max(declared_end.unwrap_or(u64::MAX));
    }
    measured.image.lies = Cell::new(Some(Box::new(lies)));
    Ok(Ok(measured))
}

fn end_declared(image: &Object<'_>, table: &BlockTable) -> Result<Option<u64>, InputError> {
    table.charge_a_look_at_each_run(image)?;
    let mut holding = table
        .runs
        .as_slice()
        .iter()
        .filter(|run| run.holding != Holding::Nothing);
    Ok(holding.try_fold(0u64, |end, run| {
        end.max(run.first_byte()).checked_add(run.bytes_declared())
    }))
}

struct RunEnding {
    decoding: Decoding,
    taken: u64,
}

fn length_decoded(
    mut decoder: RunDecoder<'_>,
    placed: &Placed,
    beyond: &mut ModuleContext,
    checksum: &mut PartitionChecksum,
    image: &Object<'_>,
) -> Result<Result<(u64, RunEnding), Limit>, InputError> {
    if !placed.run.holding.holds_data() {
        checksum.zeros(&placed.run, image)?;
        return Ok(Ok((
            placed.run.bytes_declared(),
            RunEnding {
                decoding: Decoding::Ended,
                taken: 0,
            },
        )));
    }
    let most_at_once = usize::try_from(placed.run.bytes_declared())
        .unwrap_or(usize::MAX)
        .clamp(FEWEST_BYTES_AT_ONCE, PIECE_BYTES);
    let mut piece = vec![0u8; most_at_once];
    let mut length = 0u64;
    loop {
        let filled = decoder.fill(&mut piece)?;
        checksum.decoded(&placed.run, piece.get(..filled.written).unwrap_or_default());
        length = length.saturating_add(u64::try_from(filled.written).unwrap_or(u64::MAX));
        if let Err(limit) = beyond.admit_a_declared_size(placed.starts_at.checked_add(length)) {
            return Ok(Err(limit));
        }
        if filled.decoding != Decoding::Going || filled.written == 0 {
            let taken = if filled.decoding == Decoding::Ended {
                decoder.bytes_taken()
            } else {
                placed.run.length
            };
            return Ok(Ok((
                length,
                RunEnding {
                    decoding: filled.decoding,
                    taken,
                },
            )));
        }
    }
}

impl<'o> ImageOfRuns<'o> {
    pub fn of_runs(
        image: &Object<'o>,
        runs: ChargedList<Placed>,
        length: u64,
        state: ReadingState,
    ) -> Self {
        Self {
            image: image.clone(),
            runs,
            length,
            reading: RefCell::new(None),
            kept: RefCell::new(Vec::new()),
            lies: Cell::new(None),
            state,
        }
    }

    pub fn lying_where_its_tables_do(self, accounts: Option<&Accounts>) -> Self {
        self.lies
            .set(Some(Box::new(WhereItLies::noted_in(accounts))));
        self
    }

    pub const fn runs(&self) -> &ChargedList<Placed> {
        &self.runs
    }

    pub const fn state(&self) -> ReadingState {
        self.state
    }

    fn state_of(&self, run: &Run) -> u64 {
        match run.holding {
            Holding::Adc => ADC_STATE_BYTES,
            Holding::Lzfse => LZFSE_STATE_BYTES,
            Holding::Zlib => HELD_BY_A_ZLIB_STREAM_BYTES,
            Holding::Bzip2 => LARGEST_BZIP2_BLOCK
                .min(run.bytes_declared())
                .saturating_mul(BZIP2_STATE_BYTES_FOR_EACH_OF_A_BLOCK),
            Holding::Lzma => run
                .bytes_declared()
                .saturating_add(LZMA_STATE_BESIDE_ITS_OUTPUT)
                .min(self.state.largest_decoder),
            Holding::Zeros
            | Holding::Ignored
            | Holding::Stored
            | Holding::Nothing
            | Holding::Unknown => 0,
        }
    }

    fn decoder_of(&self, run: &Run) -> Option<RunDecoder<'o>> {
        let held = if run.holding.holds_data() {
            self.image.window(run.offset, run.length)?
        } else {
            self.image.window(0, 0)?
        };
        RunDecoder::of(run, held, &DecoderMemory::of_its_own(self.state_of(run)))
            .ok()
            .flatten()
    }

    fn read_from_a_run(
        &self,
        index: usize,
        placed: &Placed,
        offset: u64,
        into: &mut [u8],
    ) -> Result<(), InputError> {
        let within = offset.saturating_sub(placed.starts_at);
        match placed.run.holding {
            Holding::Zeros | Holding::Ignored | Holding::Nothing | Holding::Unknown => {
                into.fill(0);
                return Ok(());
            }
            Holding::Stored => {
                return self
                    .image
                    .read_at(placed.run.offset.saturating_add(within), into);
            }
            Holding::Adc | Holding::Zlib | Holding::Bzip2 | Holding::Lzfse | Holding::Lzma => {}
        }
        if placed.length <= LARGEST_RUN_KEPT {
            return self.read_from_a_run_kept(index, placed, within, into);
        }
        let mut reading = self.reading.borrow_mut();
        let goes_on = reading
            .as_ref()
            .is_some_and(|reading| reading.index == index && reading.recent_from() <= within);
        if !goes_on {
            let starts_again = reading.take().is_some_and(|reading| reading.index == index);
            if starts_again {
                self.charge_a_decoder_started_again(&placed.run)?;
            }
            self.kept
                .borrow_mut()
                .truncate(runs_kept_beside(RUN_BEING_READ));
            *reading = self.decoder_of(&placed.run).map(|decoder| Reading {
                index,
                at: 0,
                decoder,
                recent: RecentBytes::default(),
            });
        }
        let Some(reading) = reading.as_mut() else {
            into.fill(0);
            return Ok(());
        };
        let held = reading
            .recent
            .copy_the_last(reading.at.saturating_sub(within), into);
        let into = into.get_mut(held..).unwrap_or_default();
        if into.is_empty() {
            return Ok(());
        }
        let mut passed_over = Vec::new();
        while reading.at < within {
            let left = usize::try_from(within.saturating_sub(reading.at))
                .unwrap_or(usize::MAX)
                .min(PIECE_BYTES);
            passed_over.resize(left, 0);
            self.image.work().charge_within_the_budget(
                passed_over
                    .as_slice()
                    .length()
                    .div_ceil(BYTES_PASSED_OVER_FOR_A_UNIT),
            )?;
            if !reading.goes_on_remembering(&mut passed_over)? {
                break;
            }
        }
        reading.goes_on_remembering(into)?;
        Ok(())
    }
}

impl ImageOfRuns<'_> {
    fn charge_a_decoder_started_again(&self, run: &Run) -> Result<(), InputError> {
        let made_ready = match run.holding {
            Holding::Bzip2 => LARGEST_BZIP2_BLOCK.min(run.bytes_declared()),
            _ => self.state_of(run),
        };
        self.image
            .charge_decoded(usize::try_from(made_ready).unwrap_or(usize::MAX))
    }

    fn read_from_a_run_kept(
        &self,
        index: usize,
        placed: &Placed,
        within: u64,
        into: &mut [u8],
    ) -> Result<(), InputError> {
        let mut kept = self.kept.borrow_mut();
        let run = if let Some(place) = kept.iter().position(|kept| kept.index == index) {
            kept.remove(place)
        } else {
            let being_read = usize::from(self.reading.borrow().is_some());
            kept.truncate(runs_kept_beside(
                being_read.saturating_add(RUN_BEING_DECODED),
            ));
            RunKept {
                index,
                bytes: self.decoded_whole(placed)?,
            }
        };
        let from = usize::try_from(within).unwrap_or(usize::MAX);
        let held = run.bytes.get(from..).unwrap_or_default();
        for (slot, byte) in into.iter_mut().zip(held) {
            *slot = *byte;
        }
        into.get_mut(held.len()..).unwrap_or_default().fill(0);
        kept.insert(0, run);
        Ok(())
    }

    fn decoded_whole(&self, placed: &Placed) -> Result<Vec<u8>, InputError> {
        let mut bytes = vec![0u8; usize::try_from(placed.length).unwrap_or(0)];
        if let Some(decoder) = self.decoder_of(&placed.run) {
            let mut reading = Reading {
                index: 0,
                at: 0,
                decoder,
                recent: RecentBytes::default(),
            };
            reading.goes_on_into(&mut bytes)?;
        }
        Ok(bytes)
    }
}

impl Reading<'_> {
    fn recent_from(&self) -> u64 {
        self.at
            .saturating_sub(self.recent.bytes.as_slice().length())
    }

    fn goes_on_remembering(&mut self, into: &mut [u8]) -> Result<bool, InputError> {
        let began_at = self.at;
        let is_full = self.goes_on_into(into)?;
        let written = usize::try_from(self.at.saturating_sub(began_at)).unwrap_or(usize::MAX);
        self.recent
            .follow_with(into.get(..written).unwrap_or_default());
        Ok(is_full)
    }

    fn goes_on_into(&mut self, into: &mut [u8]) -> Result<bool, InputError> {
        let mut written = 0usize;
        while written < into.len() {
            let room = into.get_mut(written..).unwrap_or_default();
            let filled = self.decoder.fill(room)?;
            written = written.saturating_add(filled.written);
            self.at = self
                .at
                .saturating_add(u64::try_from(filled.written).unwrap_or(u64::MAX));
            if filled.decoding != Decoding::Going || filled.written == 0 {
                break;
            }
        }
        let is_full = written == into.len();
        into.get_mut(written..).unwrap_or_default().fill(0);
        Ok(is_full)
    }
}

impl ObjectBytes for ImageOfRuns<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = into.length();
        let outside = || InputError::BeyondTheEnd {
            offset,
            wanted,
            length: self.length,
        };
        let end = offset
            .checked_add(into.length())
            .filter(|end| *end <= self.length)
            .ok_or_else(outside)?;
        let runs = self.runs.as_slice();
        let mut index = runs.partition_point(|placed| placed.end() <= offset);
        let mut at = offset;
        let mut rest = into;
        while at < end {
            self.image
                .work()
                .charge_within_the_budget(UNITS_FOR_A_RUN_FOUND)?;
            let placed = runs.get(index);
            let next_starts_at = placed.map_or(end, |placed| placed.starts_at.min(end));
            let is_in_the_run = placed.is_some_and(|placed| placed.starts_at <= at);
            let stops_at = if is_in_the_run {
                placed.map_or(end, |placed| placed.end().min(end))
            } else {
                next_starts_at
            };
            let taken = usize::try_from(stops_at.saturating_sub(at)).unwrap_or(usize::MAX);
            let (part, following) = rest.split_at_mut_checked(taken).ok_or_else(outside)?;
            match placed.filter(|_| is_in_the_run) {
                Some(placed) => {
                    self.read_from_a_run(index, placed, at, part)?;
                    index = index.saturating_add(1);
                }
                None => part.fill(0),
            }
            rest = following;
            at = stops_at;
        }
        Ok(())
    }
}

impl Regenerable for ImageOfRuns<'_> {
    fn release_reading_state(&self) {
        *self.reading.borrow_mut() = None;
        self.kept.borrow_mut().clear();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        self.state.most
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        self.lies.take()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use std::io::Write as _;

    use debar_matching::WorkMeter;

    use super::*;
    use crate::apple_disk_image::block_table::SECTOR_BYTES;
    use crate::held_bytes::BoundedMemory;

    const SECTORS_KEPT: u64 = LARGEST_RUN_KEPT / SECTOR_BYTES;

    fn contents(sectors: u64) -> Vec<u8> {
        (0u32..)
            .flat_map(|at| at.wrapping_mul(0x9e37_79b1).to_le_bytes())
            .map(|byte| byte & 0x0f)
            .take(usize::try_from(sectors * SECTOR_BYTES).unwrap())
            .collect()
    }

    fn zlib(contents: &[u8]) -> Vec<u8> {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(contents).unwrap();
        encoder.finish().unwrap()
    }

    fn zlib_run(sectors: u64, work: &WorkMeter) -> ImageOfRuns<'static> {
        let packed = zlib(&contents(sectors));
        image_of(vec![(Holding::Zlib, sectors * SECTOR_BYTES, packed)], work)
    }

    fn image_of(packed: Vec<(Holding, u64, Vec<u8>)>, work: &WorkMeter) -> ImageOfRuns<'static> {
        let mut runs = ChargedList::within(&BoundedMemory::bounded_by(None));
        let mut file = Vec::new();
        let mut starts_at = 0;
        for (holding, length, packed) in packed {
            assert!(runs.pushed(Placed {
                run: Run {
                    holding,
                    first_sector: starts_at / SECTOR_BYTES,
                    sectors: length / SECTOR_BYTES,
                    offset: file.as_slice().length(),
                    length: packed.as_slice().length(),
                },
                starts_at,
                length,
            }));
            file.extend(packed);
            starts_at += length;
        }
        let state = ReadingState {
            most: BYTES_OF_RUNS_KEPT,
            largest_decoder: u64::MAX,
        };
        ImageOfRuns::of_runs(&Object::held(file, work.clone()), runs, starts_at, state)
    }

    #[test]
    fn decoding_is_charged_by_what_it_takes_and_starting_again_by_what_it_makes_ready() {
        let literals: Vec<u8> = [vec![0xff], vec![b'x'; 128]].concat();
        let blocks = usize::try_from(LARGEST_RUN_KEPT / 128).unwrap();
        let packed = literals.repeat(blocks);
        let taken = packed.as_slice().length();
        let work = WorkMeter::unlimited();
        let image = image_of(vec![(Holding::Adc, LARGEST_RUN_KEPT, packed)], &work);
        image.read_at(0, &mut [0u8; 100]).unwrap();
        assert!(work.spent() > taken);

        let work = WorkMeter::unlimited();
        let image = image_of(
            vec![(
                Holding::Adc,
                LARGEST_RUN_KEPT + SECTOR_BYTES,
                literals.repeat(blocks + 4),
            )],
            &work,
        );
        let past_what_is_kept = LARGEST_RUN_KEPT + SECTOR_BYTES - 100;
        let before = work.spent();
        for _ in 0..5 {
            image.read_at(0, &mut [0u8; 100]).unwrap();
            image.read_at(past_what_is_kept, &mut [0u8; 100]).unwrap();
        }
        let decoded_each_time = LARGEST_RUN_KEPT / 128;
        let made_ready = ADC_STATE_BYTES / 256;
        assert!(work.spent() - before > 5 * (decoded_each_time + made_ready));
    }

    #[test]
    fn reads_back_in_a_run_too_large_to_keep_are_answered_from_its_recent_bytes() {
        let sectors = 4 * LARGEST_RUN_KEPT / SECTOR_BYTES;
        let expected = contents(sectors);
        let work = WorkMeter::unlimited();
        let image = zlib_run(sectors, &work);
        let decoded_once = {
            let once = WorkMeter::unlimited();
            let mut whole = vec![0u8; expected.len()];
            zlib_run(sectors, &once).read_at(0, &mut whole).unwrap();
            assert!(whole == expected);
            once.spent()
        };
        let back = LARGEST_RUN_KEPT / 2;
        let step = 70_001;
        let mut read = [0u8; 300];
        let mut at = 0;
        while at + 300 <= sectors * SECTOR_BYTES {
            for start in [at, at.saturating_sub(back), at.saturating_sub(1)] {
                image.read_at(start, &mut read).unwrap();
                let start = usize::try_from(start).unwrap();
                assert!(read == expected[start..start + read.len()], "at {start}");
            }
            at += step;
        }
        assert!(work.spent() < 2 * decoded_once, "{} units", work.spent());
    }

    fn recent(image: &ImageOfRuns<'_>) -> (u64, u64) {
        let reading = image.reading.borrow();
        let reading = reading.as_ref().unwrap();
        (reading.recent_from(), reading.at)
    }

    #[test]
    fn the_recent_bytes_of_a_run_never_outgrow_the_largest_run_kept() {
        let sectors = 5 * SECTORS_KEPT;
        let image = zlib_run(sectors, &WorkMeter::unlimited());
        for at in (0..sectors * SECTOR_BYTES).step_by(300_000) {
            image.read_at(at, &mut [0u8; 100]).unwrap();
            let (from, to) = recent(&image);
            assert!((1..=LARGEST_RUN_KEPT).contains(&(to - from)), "at {at}");
        }
    }

    #[test]
    fn a_read_from_just_before_the_recent_bytes_decodes_the_run_again() {
        let sectors = 4 * SECTORS_KEPT;
        let expected = contents(sectors);
        for before in [0, 1, 2] {
            let image = zlib_run(sectors, &WorkMeter::unlimited());
            image
                .read_at(3 * LARGEST_RUN_KEPT, &mut [0u8; 100])
                .unwrap();
            let (from, _) = recent(&image);
            assert!(from > before);
            let start = from - before;
            let mut read = [0u8; 100];
            image.read_at(start, &mut read).unwrap();
            let start = usize::try_from(start).unwrap();
            assert!(read == expected[start..start + 100], "{before} before");
        }
    }

    #[test]
    fn fewer_runs_are_kept_beside_one_that_is_being_read() {
        let [small, large] = [4, SECTORS_KEPT + 1].map(|sectors| {
            (
                Holding::Zlib,
                sectors * SECTOR_BYTES,
                zlib(&contents(sectors)),
            )
        });
        let lengths = [small.1, small.1, large.1, small.1];
        let runs = vec![small.clone(), small.clone(), large, small];
        let image = image_of(runs, &WorkMeter::unlimited());
        let mut starts_at = 0;
        for (length, kept) in lengths.into_iter().zip([1, 2, 1, 1]) {
            image.read_at(starts_at, &mut [0u8; 100]).unwrap();
            assert_eq!(image.kept.borrow().len(), kept, "after {starts_at}");
            starts_at += length;
        }
    }

    #[test]
    fn the_runs_kept_are_the_last_two_and_none_once_released() {
        let runs = (0..5)
            .map(|_| (Holding::Zlib, 4 * SECTOR_BYTES, zlib(&contents(4))))
            .collect();
        let image = image_of(runs, &WorkMeter::unlimited());
        for run in 0..5 {
            image
                .read_at(run * 4 * SECTOR_BYTES, &mut [0u8; 100])
                .unwrap();
        }
        assert_eq!(image.kept.borrow().len(), MOST_RUNS_KEPT);
        assert!(image.most_reading_state_bytes() >= 2 * LARGEST_RUN_KEPT);
        image.release_reading_state();
        assert!(image.kept.borrow().is_empty());
        assert!(image.reading.borrow().is_none());
    }

    #[test]
    fn the_memory_stated_is_that_of_the_largest_decoder_beside_the_runs_kept() {
        let work = WorkMeter::unlimited();
        let image = image_of(Vec::new(), &work);
        for (holding, least) in [
            (Holding::Zlib, 32 * 1024),
            (Holding::Bzip2, 4 * LARGEST_BZIP2_BLOCK),
            (Holding::Adc, 0x1_0000),
        ] {
            let run = Run {
                holding,
                first_sector: 0,
                sectors: 4096,
                offset: 0,
                length: 0,
            };
            assert!(image.state_of(&run) >= least, "{holding:?}");
            assert!(ReadingState::OF_WHAT_THE_REFERENCE_READS.most >= least + BYTES_OF_RUNS_KEPT);
        }
    }

    #[test]
    fn a_run_found_is_charged_even_when_it_holds_nothing() {
        let work = WorkMeter::unlimited();
        let runs = (0..100).map(|_| (Holding::Zeros, SECTOR_BYTES, Vec::new()));
        let image = image_of(runs.collect(), &work);
        let mut whole = vec![0u8; 100 * 512];
        image.read_at(0, &mut whole).unwrap();
        assert!(work.spent() >= 100 * UNITS_FOR_A_RUN_FOUND);
    }

    #[test]
    fn runs_too_large_to_keep_are_read_by_turns() {
        let sectors = SECTORS_KEPT + 1;
        let contents = contents(sectors);
        let length = sectors * SECTOR_BYTES;
        let other: Vec<u8> = contents.iter().map(|byte| byte ^ 0xff).collect();
        let runs = [&contents, &other]
            .map(|contents| (Holding::Zlib, length, zlib(contents)))
            .to_vec();
        let image = image_of(runs, &WorkMeter::unlimited());
        for at in [10, 300, 700_000] {
            for (start, expected) in [(0, &contents), (length, &other)] {
                let mut piece = [0u8; 100];
                image
                    .read_at(start + u64::try_from(at).unwrap(), &mut piece)
                    .unwrap();
                assert_eq!(piece[..], expected[at..at + 100], "{start} {at}");
            }
        }
    }

    fn read_backwards(image: &ImageOfRuns<'_>, expected: &[u8], reads: usize) {
        let step = expected.len() / reads;
        for at in (0..reads).rev().map(|read| read * step) {
            let mut piece = [0u8; 100];
            image
                .read_at(u64::try_from(at).unwrap(), &mut piece)
                .unwrap();
            assert_eq!(piece[..], expected[at..at + 100], "{at}");
        }
    }

    #[test]
    fn a_run_is_read_backwards_as_it_is_forwards() {
        for sectors in [40, SECTORS_KEPT, SECTORS_KEPT + 1] {
            let image = zlib_run(sectors, &WorkMeter::unlimited());
            read_backwards(&image, &contents(sectors), 9);
        }
    }

    #[test]
    fn a_run_small_enough_to_keep_is_decoded_once_however_often_it_is_read() {
        let charged_for = |reads: usize| {
            let work = WorkMeter::unlimited();
            read_backwards(
                &zlib_run(SECTORS_KEPT, &work),
                &contents(SECTORS_KEPT),
                reads,
            );
            work.spent()
        };
        assert!(charged_for(200) < charged_for(2) * 2);
    }
}
