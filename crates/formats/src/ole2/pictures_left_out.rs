use std::collections::VecDeque;
use std::rc::Rc;

use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, PartBytes};
use crate::object::{Object, Regenerable as _};
use crate::ole2::compressed_picture::{CompressedPicture, inflated_to_its_end};
use crate::ole2::delayed_pictures::DelayedPictures;
use crate::ole2::drawing_records::drawings_of_a_workbook;
use crate::ole2::picture_records::{
    BYTES_SEEN_OF_A_RECORD, BehindAMetafile, CompressedMetafile, HIGH_BYTE_OF_A_PICTURES_KIND,
    HIGH_BYTE_OF_THE_KIND_AT, Metafile, PictureOfAnEntry, a_picture_can_be_followed_at,
    picture_of_an_entry, what_lies_behind_a_metafile,
};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, ReadAlone, StreamChain, UnitsRead};
use crate::ole2::stream_decoding::child_owed;

const BLOCK_BYTES: usize = 64 * 1024;
const UNITS_FOR_A_PLACE_LOOKED_AT: u64 = 4;
const UNITS_FOR_A_PICTURE: u64 = 1_024;
const STREAMS_THAT_HOLD_PICTURES: [(&str, HeldIn); 6] = [
    ("0table", HeldIn::TheTables),
    ("1table", HeldIn::TheTables),
    ("data", HeldIn::TheData),
    ("worddocument", HeldIn::TheText),
    ("workbook", HeldIn::AWorkbook),
    ("book", HeldIn::AWorkbook),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HeldIn {
    TheTables,
    TheData,
    TheText,
    AWorkbook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct StreamNoted {
    held_in: HeldIn,
    chain: StreamChain,
    both_readings_agree: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectorsRead {
    AsTheFormatDefines,
    AsTheReferenceDoes,
    InEveryWay,
}

struct Reading {
    sectors: SectorsRead,
    next: usize,
    units_read: UnitsRead,
}

pub struct SectorsToRead<'s, 'o> {
    pub as_the_format_defines: &'s Rc<Sectors<'o>>,
    pub as_the_reference_does: Option<&'s Rc<Sectors<'o>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PicturesStep {
    On,
    NoPlaceLeft,
    Ended,
}

pub struct PicturesLeftOut<'o> {
    noted: ChargedList<StreamNoted>,
    delayed: DelayedPictures,
    reading: Option<Reading>,
    searches: Vec<Search<'o>>,
}

impl<'o> PicturesLeftOut<'o> {
    pub fn none_yet(memory: &BoundedMemory) -> Self {
        Self {
            noted: ChargedList::within(memory),
            delayed: DelayedPictures::none_yet(memory),
            reading: None,
            searches: Vec::new(),
        }
    }

    pub fn note(
        &mut self,
        sectors: &Sectors<'_>,
        name: Option<&str>,
        chain: StreamChain,
    ) -> Result<(), InputError> {
        let Some((_, held_in)) = STREAMS_THAT_HOLD_PICTURES
            .iter()
            .find(|(holder, _)| name == Some(*holder))
            .filter(|_| chain.declared_size > 0)
        else {
            return Ok(());
        };
        sectors.charge_an_entry_kept()?;
        if !self.noted.pushed(StreamNoted {
            held_in: *held_in,
            chain,
            both_readings_agree: false,
        }) {
            sectors.note_reading_refused();
        }
        Ok(())
    }

    pub fn next(
        &mut self,
        sectors: &SectorsToRead<'_, 'o>,
        units_unread: impl Fn(&Sectors<'o>) -> UnitsRead,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<PicturesStep, ModuleError> {
        if let Some(search) = self.searches.last_mut() {
            match search.next(&mut self.delayed, context, pending)? {
                PicturesStep::On => {}
                PicturesStep::Ended => drop(self.searches.pop()),
                PicturesStep::NoPlaceLeft => return Ok(PicturesStep::NoPlaceLeft),
            }
            return Ok(PicturesStep::On);
        }
        let reading = if let Some(reading) = self.reading.take() {
            reading
        } else {
            self.noted.sort_unstable();
            self.noted.join_neighbours(|before, next| before == next);
            Reading {
                sectors: SectorsRead::AsTheFormatDefines,
                next: 0,
                units_read: units_unread(sectors.as_the_format_defines),
            }
        };
        let reading = self.reading.insert(reading);
        let read_now = match reading.sectors {
            SectorsRead::AsTheFormatDefines => sectors.as_the_format_defines,
            SectorsRead::AsTheReferenceDoes => match sectors.as_the_reference_does {
                Some(otherwise) => otherwise,
                None => return Ok(PicturesStep::Ended),
            },
            SectorsRead::InEveryWay => return Ok(PicturesStep::Ended),
        };
        let Some(noted) = self.noted.get_mut(reading.next) else {
            reading.next = 0;
            if reading.sectors == SectorsRead::AsTheFormatDefines
                && let Some(otherwise) = sectors.as_the_reference_does
            {
                reading.sectors = SectorsRead::AsTheReferenceDoes;
                reading.units_read = units_unread(otherwise);
            } else {
                reading.sectors = SectorsRead::InEveryWay;
                if self.delayed.one_was_not_followed() {
                    context.reached_silently(Limit::DamagedStructure);
                }
            }
            return Ok(PicturesStep::On);
        };
        reading.next = reading.next.saturating_add(1);
        let other_reading = match reading.sectors {
            SectorsRead::AsTheFormatDefines => sectors.as_the_reference_does,
            SectorsRead::AsTheReferenceDoes | SectorsRead::InEveryWay => None,
        };
        if noted.both_readings_agree {
            return Ok(PicturesStep::On);
        }
        let read = match ChainedStream::read_alone(
            read_now,
            noted.chain,
            &mut reading.units_read,
            other_reading.map(Rc::as_ref),
            None,
        )? {
            ReadAlone::Read(read) => *read,
            ReadAlone::SharesMoreThanMayBeReadAgain => {
                context.reached_silently(Limit::ExtraSize);
                return Ok(PicturesStep::On);
            }
            ReadAlone::WithoutMemory => return Ok(PicturesStep::On),
        };
        noted.both_readings_agree = read.lies_where_the_other_reading_puts_it;
        let held_in = noted.held_in;
        let holder = read
            .stream
            .knowing_where_its_units_lie()?
            .and_then(ChainedStream::into_an_object);
        let Some(holder) = holder else {
            read_now.note_reading_refused();
            return Ok(PicturesStep::On);
        };
        self.search_in(holder, held_in, read_now)?;
        Ok(PicturesStep::On)
    }

    fn search_in(
        &mut self,
        holder: Object<'o>,
        held_in: HeldIn,
        sectors: &Sectors<'o>,
    ) -> Result<(), InputError> {
        match held_in {
            HeldIn::AWorkbook => {
                match drawings_of_a_workbook(&holder, sectors.memory())? {
                    Some(drawings) => self.searches.extend(
                        drawings
                            .into_iter()
                            .map(|drawing| Search::of(drawing, held_in)),
                    ),
                    None => sectors.note_reading_refused(),
                }
                holder.release_reading_state();
            }
            HeldIn::TheText => {
                self.delayed.put_in_order();
                self.searches.push(Search::of(holder, held_in));
            }
            HeldIn::TheTables | HeldIn::TheData => self.searches.push(Search::of(holder, held_in)),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct Candidate {
    data_at: u64,
    record_ends_at: u64,
    metafile: CompressedMetafile,
}

struct Search<'o> {
    holder: Object<'o>,
    held_in: HeldIn,
    block: Vec<u8>,
    block_at: Option<u64>,
    looked_to: usize,
    candidates: Vec<Candidate>,
    read_up_to: u64,
    bytes_that_may_be_read_again: u64,
}

impl Drop for Search<'_> {
    fn drop(&mut self) {
        self.holder.release_reading_state();
    }
}

impl<'o> Search<'o> {
    fn of(holder: Object<'o>, held_in: HeldIn) -> Self {
        Self {
            bytes_that_may_be_read_again: holder.length(),
            holder,
            held_in,
            block: Vec::new(),
            block_at: None,
            looked_to: 0,
            candidates: Vec::new(),
            read_up_to: 0,
        }
    }

    fn next(
        &mut self,
        delayed: &mut DelayedPictures,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<PicturesStep, ModuleError> {
        while pending.is_empty() {
            if let Some(candidate) = self.candidates.pop() {
                if let Some(limit) = context.no_place_beyond_the_reference() {
                    context.reached_beyond_the_reference(limit);
                    return Ok(PicturesStep::NoPlaceLeft);
                }
                self.picture_of(candidate, context, pending)?;
            } else if let Some(from) = self.next_record()? {
                self.look_at_the_record(from, delayed, context);
            } else {
                return Ok(PicturesStep::Ended);
            }
        }
        Ok(PicturesStep::On)
    }

    fn next_record(&mut self) -> Result<Option<usize>, InputError> {
        loop {
            let searched_to = self
                .block
                .len()
                .min(BLOCK_BYTES.saturating_add(HIGH_BYTE_OF_THE_KIND_AT));
            let found = self
                .block
                .get(self.looked_to..searched_to)
                .and_then(|rest| memchr::memchr(HIGH_BYTE_OF_A_PICTURES_KIND, rest));
            let Some(found) = found else {
                if !self.has_a_next_block()? {
                    return Ok(None);
                }
                continue;
            };
            self.holder
                .work()
                .charge_within_the_budget(UNITS_FOR_A_PLACE_LOOKED_AT)?;
            let kind_ends_at = self.looked_to.saturating_add(found);
            self.looked_to = kind_ends_at.saturating_add(1);
            if let Some(from) = kind_ends_at.checked_sub(HIGH_BYTE_OF_THE_KIND_AT) {
                return Ok(Some(from));
            }
        }
    }

    fn has_a_next_block(&mut self) -> Result<bool, InputError> {
        let at = self.block_at.map_or(0, |at| {
            at.saturating_add(u64::try_from(BLOCK_BYTES).unwrap_or(u64::MAX))
        });
        let left = self.holder.length().saturating_sub(at);
        if left == 0 {
            return Ok(false);
        }
        let there = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(BLOCK_BYTES.saturating_add(BYTES_SEEN_OF_A_RECORD));
        self.block.resize(there, 0);
        self.block_at = Some(at);
        self.looked_to = HIGH_BYTE_OF_THE_KIND_AT;
        self.holder.read_at(at, &mut self.block)?;
        self.holder
            .work()
            .charge_bytes_within_the_budget(ByteWork::Searched, self.block.as_slice().length())?;
        Ok(true)
    }

    fn look_at_the_record(
        &mut self,
        from: usize,
        delayed: &mut DelayedPictures,
        context: &mut ModuleContext,
    ) {
        let seen_to = from
            .saturating_add(BYTES_SEEN_OF_A_RECORD)
            .min(self.block.len());
        let seen = self.block.get(from..seen_to).unwrap_or_default();
        let at = self
            .block_at
            .unwrap_or(0)
            .saturating_add(u64::try_from(from).unwrap_or(u64::MAX));
        if self.held_in == HeldIn::TheText
            && let Some(was_followed) = delayed.listed_at(at)
        {
            *was_followed |= a_picture_can_be_followed_at(seen);
        }
        if let Some(metafile) = Metafile::of(seen) {
            let holds_only_records = match self.held_in {
                HeldIn::TheData | HeldIn::AWorkbook => true,
                HeldIn::TheTables | HeldIn::TheText => false,
            };
            if holds_only_records && metafile.is_deflated_data_that_is_not_there() {
                context.reached_silently(Limit::DamagedStructure);
            }
            for found in [
                metafile.at_the_other_place,
                metafile.where_its_instance_puts_it,
            ]
            .into_iter()
            .flatten()
            {
                self.candidates.push(Candidate {
                    data_at: at.saturating_add(u64::try_from(found.data_at).unwrap_or(u64::MAX)),
                    record_ends_at: at.saturating_add(metafile.ends_at),
                    metafile: found,
                });
            }
            return;
        }
        if self.held_in == HeldIn::TheText {
            return;
        }
        let was_followed = match picture_of_an_entry(seen) {
            None => true,
            Some(PictureOfAnEntry::LiesAt(within)) => {
                a_picture_can_be_followed_at(seen.get(within..).unwrap_or_default())
            }
            Some(PictureOfAnEntry::IsNowhere) => false,
            Some(PictureOfAnEntry::IsDelayedTo(_)) if self.held_in == HeldIn::AWorkbook => false,
            Some(PictureOfAnEntry::IsDelayedTo(at)) => {
                if !delayed.noted(at) {
                    context.reached_silently(Limit::RegeneratedReadingMemory);
                }
                true
            }
        };
        if !was_followed {
            context.reached_silently(Limit::DamagedStructure);
        }
    }

    fn picture_of(
        &mut self,
        candidate: Candidate,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        let Candidate {
            data_at, metafile, ..
        } = candidate;
        self.holder
            .work()
            .charge_within_the_budget(UNITS_FOR_A_PICTURE)?;
        if data_at < self.read_up_to && self.bytes_that_may_be_read_again == 0 {
            context.reached_silently(Limit::ExtraSize);
            return Ok(());
        }
        let Some(compressed) = self.holder.onward_from(data_at) else {
            return Ok(());
        };
        let Ok(inflated) = inflated_to_its_end(&compressed, context)? else {
            return Ok(());
        };
        let data_ends_at = data_at.saturating_add(inflated.compressed_length);
        self.bytes_that_may_be_read_again = self
            .bytes_that_may_be_read_again
            .saturating_sub(self.read_up_to.min(data_ends_at).saturating_sub(data_at));
        self.read_up_to = self.read_up_to.max(data_ends_at);
        let is_as_long_as_stated = inflated.length == u64::from(metafile.declared_length)
            && inflated.compressed_length == u64::from(metafile.declared_compressed_length);
        let rest_is_understood = !inflated.is_whole
            || self.the_rest_is_understood(data_ends_at, candidate.record_ends_at)?;
        if metafile.is_stated && !(inflated.is_whole && is_as_long_as_stated && rest_is_understood)
        {
            context.reached_silently(Limit::DamagedStructure);
        }
        if inflated.length > LARGEST_OBJECT_LEFT_UNSCANNED
            && (inflated.is_whole || metafile.is_stated)
            && let Some(picture) = CompressedPicture::of(&self.holder, data_at, &inflated, context)?
        {
            pending.push_back(child_owed(
                PartBytes::Regenerable(Box::new(picture)),
                context,
            ));
        }
        Ok(())
    }

    fn the_rest_is_understood(&mut self, from: u64, to: u64) -> Result<bool, InputError> {
        if from == to {
            return Ok(true);
        }
        if from > to || to > self.holder.length() {
            return Ok(false);
        }
        let mut rest = [0u8; BYTES_SEEN_OF_A_RECORD];
        let there = usize::try_from(to.saturating_sub(from))
            .unwrap_or(usize::MAX)
            .min(rest.len());
        let seen = rest.get_mut(..there).unwrap_or_default();
        self.holder.read_at(from, seen)?;
        let metafile = match what_lies_behind_a_metafile(seen) {
            BehindAMetafile::AnAlternate(metafile) => metafile,
            BehindAMetafile::AnAlternateThatIsNotDeflated => return Ok(true),
            BehindAMetafile::NoPicture => return Ok(false),
        };
        self.candidates.push(Candidate {
            data_at: from.saturating_add(u64::try_from(metafile.data_at).unwrap_or(u64::MAX)),
            record_ends_at: to,
            metafile,
        });
        Ok(true)
    }
}
