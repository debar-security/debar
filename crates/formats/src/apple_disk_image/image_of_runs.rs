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

const PIECE_BYTES: usize = 16 * 1024;
const LZFSE_STATE_BYTES: u64 = 1024 * 1024;
const ADC_STATE_BYTES: u64 = 0x1_0000;
const LZMA_STATE_BESIDE_ITS_OUTPUT: u64 = 1024 * 1024;
const UNITS_FOR_A_RUN_FOUND: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Placed {
    run: Run,
    starts_at: u64,
    length: u64,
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
    lies: Cell<Option<Box<WhereItLies>>>,
    most_state: u64,
    largest_decoder: u64,
}

struct Reading<'o> {
    index: usize,
    at: u64,
    decoder: RunDecoder<'o>,
}

pub struct Measured<'o> {
    pub image: ImageOfRuns<'o>,
    pub checksum: PartitionChecksum,
    pub damaged: bool,
    pub undecoded: bool,
}

pub fn image_of_the_runs<'o>(
    image: &Object<'o>,
    table: &BlockTable,
    data_fork_starts_at: u64,
    beyond: &mut ModuleContext,
    accounts: Option<&Accounts>,
) -> Result<Result<Measured<'o>, Limit>, InputError> {
    let mut lies = WhereItLies::noted_in(accounts);
    let mut measured = Measured {
        image: ImageOfRuns {
            image: image.clone(),
            runs: ChargedList::within(beyond.regenerated_reading()),
            length: 0,
            reading: RefCell::new(None),
            lies: Cell::new(None),
            most_state: 0,
            largest_decoder: beyond.decoder_memory().room_left(),
        },
        checksum: PartitionChecksum::of_nothing(),
        damaged: false,
        undecoded: false,
    };
    for run in table.runs.as_slice() {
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
        let offset = data_fork_starts_at
            .saturating_add(table.data_starts_at)
            .saturating_add(run.offset);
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
            lies.read_on_from(ObjectWindow {
                offset: in_its_place.run.offset,
                length: present,
            });
        }
        let Some(opened) = measured.image.decoder_of(&in_its_place.run) else {
            measured.undecoded = true;
            continue;
        };
        let decoded = length_decoded(opened, &in_its_place, beyond, &mut measured.checksum, image)?;
        let (length, decoding) = match decoded {
            Ok(decoded) => decoded,
            Err(limit) => return Ok(Err(limit)),
        };
        measured.damaged |= decoding != Decoding::Ended;
        measured.image.most_state = measured
            .image
            .most_state
            .max(measured.image.state_of(&in_its_place.run));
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

fn length_decoded(
    mut decoder: RunDecoder<'_>,
    placed: &Placed,
    beyond: &mut ModuleContext,
    checksum: &mut PartitionChecksum,
    image: &Object<'_>,
) -> Result<Result<(u64, Decoding), Limit>, InputError> {
    if let RunDecoder::Zeros { left } = &decoder {
        checksum.zeros(&placed.run, image)?;
        return Ok(Ok((*left, Decoding::Ended)));
    }
    let mut piece = vec![0u8; PIECE_BYTES];
    let mut length = 0u64;
    loop {
        let filled = decoder.fill(&mut piece)?;
        checksum.decoded(&placed.run, piece.get(..filled.written).unwrap_or_default());
        length = length.saturating_add(u64::try_from(filled.written).unwrap_or(u64::MAX));
        if let Err(limit) = beyond.admit_a_declared_size(placed.starts_at.checked_add(length)) {
            return Ok(Err(limit));
        }
        if filled.decoding != Decoding::Going || filled.written == 0 {
            return Ok(Ok((length, filled.decoding)));
        }
    }
}

impl<'o> ImageOfRuns<'o> {
    fn state_of(&self, run: &Run) -> u64 {
        match run.holding {
            Holding::Adc => ADC_STATE_BYTES,
            Holding::Lzfse => LZFSE_STATE_BYTES,
            Holding::Lzma => run
                .bytes_declared()
                .saturating_add(LZMA_STATE_BESIDE_ITS_OUTPUT)
                .min(self.largest_decoder),
            Holding::Zeros
            | Holding::Ignored
            | Holding::Stored
            | Holding::Zlib
            | Holding::Bzip2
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
        let mut reading = self.reading.borrow_mut();
        let goes_on = reading
            .as_ref()
            .is_some_and(|reading| reading.index == index && reading.at <= within);
        if !goes_on {
            *reading = None;
            *reading = self.decoder_of(&placed.run).map(|decoder| Reading {
                index,
                at: 0,
                decoder,
            });
        }
        let Some(reading) = reading.as_mut() else {
            into.fill(0);
            return Ok(());
        };
        let mut passed_over = Vec::new();
        while reading.at < within {
            let left = usize::try_from(within.saturating_sub(reading.at))
                .unwrap_or(usize::MAX)
                .min(PIECE_BYTES);
            passed_over.resize(left, 0);
            if !reading.goes_on_into(&mut passed_over)? {
                break;
            }
        }
        reading.goes_on_into(into)?;
        Ok(())
    }
}

impl Reading<'_> {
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
    }

    fn most_reading_state_bytes(&self) -> u64 {
        self.most_state
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        self.lies.take()
    }
}
