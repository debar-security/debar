use std::rc::{Rc, Weak};

use debar_image::FoundBy;
use debar_matching::{ByteWork, ChargedObjectBytes, DecodingWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::WhereItLies;
use crate::held_bytes::{BoundedMemory, ChargedRoom, HeldBytes};
use crate::lines_read::LinesRead;
use crate::places_handed_on::{PlaceOfAPart, PlacesHandedOn};

pub trait Regenerable: ObjectBytes {
    fn release_reading_state(&self);

    fn most_reading_state_bytes(&self) -> u64;

    fn fragments_in_its_container(
        &self,
        sorted_starts: &[u64],
        apart: &ReadApart,
    ) -> Result<Vec<u64>, InputError> {
        let _ = (sorted_starts, apart);
        Ok(Vec::new())
    }

    fn waits_holding_only_its_place(&self) -> bool {
        false
    }

    fn lines_read(&self) -> Option<LinesRead> {
        None
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        None
    }
}

pub struct ReadApart {
    pub work: WorkMeter,
    pub memory: BoundedMemory,
}

#[derive(Clone)]
pub struct ReadingCharged {
    _held_while_read: Rc<ChargedRoom>,
}

impl ReadingCharged {
    #[must_use]
    pub fn within(memory: &BoundedMemory, most_reading_state_bytes: u64) -> Option<Self> {
        memory
            .room_for(most_reading_state_bytes)
            .map(|charged| Self {
                _held_while_read: Rc::new(charged),
            })
    }

    #[cfg(test)]
    pub(crate) fn of_nothing() -> Self {
        Self {
            _held_while_read: Rc::new(ChargedRoom::charged_to(
                &crate::held_bytes::ProducedBytesHeld::default(),
                0,
            )),
        }
    }
}

pub struct ReleasedLater<'o>(Weak<dyn Regenerable + 'o>);

impl ReleasedLater<'_> {
    #[must_use]
    pub fn is_still_held(&self) -> bool {
        self.0.strong_count() > 0
    }

    pub fn release_if_still_held(&self) {
        if let Some(producer) = self.0.upgrade() {
            producer.release_reading_state();
        }
    }
}

#[derive(Clone)]
pub struct Object<'o> {
    whole: Rc<dyn ObjectBytes + 'o>,
    its_own_producer: Option<Rc<dyn Regenerable + 'o>>,
    reading_charged: Option<ReadingCharged>,
    source: Source,
    read_from_the_scanned_file: bool,
    start: u64,
    length: u64,
    told_to_its_runs: Option<Rc<ToldToTheRuns>>,
    work: WorkMeter,
    charging_apart: Option<ChargingApart>,
}

#[derive(Clone)]
struct ChargingApart {
    instead_of: WorkMeter,
    reading: Reading,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    ForTheFirstTime,
    Again,
}

#[derive(Clone, Default)]
struct ToldToTheRuns {
    found_behind: Option<u64>,
    recognised_at: Option<u64>,
    handed_on_by_earlier_runs: Vec<Rc<PlacesHandedOn>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    ScannedInput,
    Positional,
    Kept,
    Regenerated,
}

impl<'o> Object<'o> {
    pub fn borrowed(bytes: &'o dyn ObjectBytes, work: WorkMeter) -> Self {
        Self::whole(Rc::new(bytes), Source::ScannedInput, work)
    }

    pub fn of_the_scanned_file(bytes: &'o dyn ObjectBytes, work: WorkMeter) -> Self {
        Self {
            read_from_the_scanned_file: true,
            ..Self::borrowed(bytes, work)
        }
    }

    #[must_use]
    pub fn held(bytes: Vec<u8>, work: WorkMeter) -> Self {
        Self::whole(Rc::new(Held(bytes)), Source::Positional, work)
    }

    #[must_use]
    pub fn shared(bytes: Rc<HeldBytes>, work: WorkMeter) -> Self {
        Self::whole(Rc::new(Shared(bytes)), Source::Positional, work)
    }

    #[must_use]
    pub fn kept(bytes: Rc<dyn ObjectBytes + 'o>, work: WorkMeter) -> Self {
        Self::whole(bytes, Source::Kept, work)
    }

    #[must_use]
    pub fn regenerable(
        producer: Box<dyn Regenerable + 'o>,
        work: WorkMeter,
        reading_charged: ReadingCharged,
    ) -> Self {
        let producer: Rc<dyn Regenerable + 'o> = Rc::from(producer);
        Self {
            its_own_producer: Some(Rc::clone(&producer)),
            reading_charged: Some(reading_charged),
            ..Self::whole(producer, Source::Regenerated, work)
        }
    }

    fn whole(whole: Rc<dyn ObjectBytes + 'o>, source: Source, work: WorkMeter) -> Self {
        let length = whole.length();
        Self {
            whole,
            its_own_producer: None,
            reading_charged: None,
            source,
            read_from_the_scanned_file: false,
            start: 0,
            length,
            told_to_its_runs: None,
            work,
            charging_apart: None,
        }
    }

    #[must_use]
    pub fn released_later(&self) -> Option<ReleasedLater<'o>> {
        self.its_own_producer
            .as_ref()
            .map(|producer| ReleasedLater(Rc::downgrade(producer)))
    }

    #[must_use]
    pub fn work(&self) -> WorkMeter {
        self.work.clone()
    }

    pub fn charge_decoding(&self, work: DecodingWork) -> Result<(), InputError> {
        self.work.charge_decoding_within_the_budget(work)
    }

    pub fn charge_decoded(&self, decoded: usize) -> Result<(), InputError> {
        self.work.charge_bytes_within_the_budget(
            ByteWork::Decoded,
            u64::try_from(decoded).unwrap_or(u64::MAX),
        )
    }

    pub fn charge_read_as_comment_text(&self, stored: usize) -> Result<(), InputError> {
        self.work.charge_bytes_within_the_budget(
            ByteWork::ReadAsCommentText,
            u64::try_from(stored).unwrap_or(u64::MAX),
        )
    }

    pub fn count_decoded_after_the_budget(&self, decoded: usize) {
        self.work.charge_bytes(
            ByteWork::Decoded,
            u64::try_from(decoded).unwrap_or(u64::MAX),
        );
    }

    #[must_use]
    pub const fn offset_in_the_scanned_file(&self) -> Option<u64> {
        if self.read_from_the_scanned_file {
            Some(self.start)
        } else {
            None
        }
    }

    #[must_use]
    pub fn is_held_by_debar(&self) -> bool {
        match self.source {
            Source::Positional | Source::Kept => true,
            Source::ScannedInput | Source::Regenerated => false,
        }
    }

    #[must_use]
    pub fn is_regenerated(&self) -> bool {
        self.source == Source::Regenerated
    }

    #[must_use]
    pub fn is_a_whole_kept_unit(&self) -> bool {
        self.source == Source::Kept && self.start == 0 && self.length == self.whole.length()
    }

    #[must_use]
    pub fn bytes_held_to_join_it(&self) -> u64 {
        self.whole.bytes_held_to_join_it()
    }

    #[must_use]
    pub fn is_read_from_the_scanned_input(&self) -> bool {
        self.source == Source::ScannedInput
    }

    #[must_use]
    pub fn lines_read(&self) -> Option<LinesRead> {
        self.its_own_producer.as_ref()?.lines_read()
    }

    #[must_use]
    pub fn waits_holding_only_its_place(&self) -> bool {
        match self.source {
            Source::ScannedInput => true,
            Source::Regenerated => self
                .its_own_producer
                .as_ref()
                .is_some_and(|producer| producer.waits_holding_only_its_place()),
            Source::Positional | Source::Kept => false,
        }
    }

    #[must_use]
    pub fn read_again_and_metered_by(self, work: WorkMeter) -> Self {
        self.charged_apart_to(work, Reading::Again)
    }

    #[must_use]
    pub fn metered_by(self, work: WorkMeter) -> Self {
        let reading = self
            .charging_apart
            .as_ref()
            .map_or(Reading::ForTheFirstTime, |apart| apart.reading);
        self.charged_apart_to(work, reading)
    }

    fn charged_apart_to(self, work: WorkMeter, reading: Reading) -> Self {
        let instead_of = self
            .charging_apart
            .as_ref()
            .map_or_else(|| self.work.clone(), |apart| apart.instead_of.clone());
        Self {
            work,
            charging_apart: Some(ChargingApart {
                instead_of,
                reading,
            }),
            ..self
        }
    }

    pub fn note_the_mark_it_was_recognised_by(&mut self, at: Option<u64>) {
        if at != self.recognised_at() {
            self.told_to_later_runs().recognised_at = at;
        }
    }

    #[must_use]
    pub fn recognised_at(&self) -> Option<u64> {
        self.told_to_its_runs.as_ref()?.recognised_at
    }

    pub fn note_the_object_it_was_found_in(&mut self, outer: &Self) {
        let behind = self
            .start
            .checked_sub(outer.start)
            .filter(|_| Rc::ptr_eq(&self.whole, &outer.whole));
        if behind.is_some() {
            self.told_to_later_runs().found_behind = behind;
        }
    }

    #[must_use]
    pub fn bytes_ahead_where_it_was_found(&self) -> Option<Self> {
        let length = self.told_to_its_runs.as_ref()?.found_behind?;
        Some(Self {
            start: self.start.checked_sub(length)?,
            length,
            its_own_producer: None,
            told_to_its_runs: None,
            ..self.clone()
        })
    }

    pub fn note_a_run_that_handed_on(&mut self, places: PlacesHandedOn) {
        self.told_to_later_runs()
            .handed_on_by_earlier_runs
            .push(places.of_a_run_that_ended());
    }

    pub fn was_handed_on(
        &self,
        place: &PlaceOfAPart,
        found_by: FoundBy,
    ) -> Result<bool, InputError> {
        let Some(told) = &self.told_to_its_runs else {
            return Ok(false);
        };
        for run in &told.handed_on_by_earlier_runs {
            if run.spare_handing_on(place, found_by, &self.work)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn told_to_later_runs(&mut self) -> &mut ToldToTheRuns {
        Rc::make_mut(self.told_to_its_runs.get_or_insert_default())
    }

    #[must_use]
    pub fn window(&self, offset: u64, length: u64) -> Option<Self> {
        if offset.checked_add(length)? > self.length {
            return None;
        }
        Some(Self {
            whole: Rc::clone(&self.whole),
            its_own_producer: None,
            reading_charged: self.reading_charged.clone(),
            source: self.source,
            read_from_the_scanned_file: self.read_from_the_scanned_file,
            start: self.start.checked_add(offset)?,
            length,
            told_to_its_runs: None,
            work: self.work.clone(),
            charging_apart: self.charging_apart.clone(),
        })
    }

    #[must_use]
    pub fn read_again_on(&self, work: WorkMeter) -> Self {
        Self {
            whole: Rc::new(ReadAgain(Rc::clone(&self.whole))),
            its_own_producer: self.its_own_producer.clone(),
            reading_charged: self.reading_charged.clone(),
            source: self.source,
            read_from_the_scanned_file: self.read_from_the_scanned_file,
            start: self.start,
            length: self.length,
            told_to_its_runs: self.told_to_its_runs.clone(),
            work,
            charging_apart: self.charging_apart.clone(),
        }
    }

    #[must_use]
    pub fn onward_from(&self, offset: u64) -> Option<Self> {
        self.window(offset, self.length.checked_sub(offset)?)
    }
}

impl ObjectBytes for Object<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let at = self.charged_read_within_the_whole(offset, into.len())?;
        let read = match &self.charging_apart {
            None => self.whole.read_at(at, into),
            Some(ChargingApart {
                instead_of,
                reading: Reading::ForTheFirstTime,
            }) => instead_of.charging_instead_while(&self.work, || self.whole.read_at(at, into)),
            Some(ChargingApart {
                reading: Reading::Again,
                ..
            }) => self.whole_read_again_at(at, into),
        };
        match read {
            Ok(()) => Ok(()),
            Err(error) => Err(self.started_over_after(error)),
        }
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let at = self.charged_read_within_the_whole(offset, into.len())?;
        match self.whole_read_again_at(at, into) {
            Ok(()) => Ok(()),
            Err(error) => Err(self.started_over_after(error)),
        }
    }

    fn start_over(&self) {
        self.whole_started_over();
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        let start = usize::try_from(self.start).ok()?;
        let end = start.checked_add(usize::try_from(self.length).ok()?)?;
        self.whole.bytes_in_memory()?.get(start..end)
    }
}

impl Regenerable for Object<'_> {
    fn release_reading_state(&self) {
        if let Some(producer) = &self.its_own_producer {
            producer.release_reading_state();
        }
    }

    fn most_reading_state_bytes(&self) -> u64 {
        self.its_own_producer
            .as_ref()
            .map_or(0, |producer| producer.most_reading_state_bytes())
    }

    fn fragments_in_its_container(
        &self,
        sorted_starts: &[u64],
        apart: &ReadApart,
    ) -> Result<Vec<u64>, InputError> {
        self.its_own_producer
            .as_ref()
            .map_or(Ok(Vec::new()), |producer| {
                producer.fragments_in_its_container(sorted_starts, apart)
            })
    }
}

impl ChargedObjectBytes for Object<'_> {
    fn meter_each_read_charges(&self) -> &WorkMeter {
        &self.work
    }
}

impl Object<'_> {
    fn whole_read_again_at(&self, at: u64, into: &mut [u8]) -> Result<(), InputError> {
        match &self.charging_apart {
            None => self.whole.read_again_at(at, into),
            Some(apart) => apart
                .instead_of
                .charging_instead_while(&self.work, || self.whole.read_again_at(at, into)),
        }
    }

    #[cold]
    #[inline(never)]
    fn started_over_after(&self, error: InputError) -> InputError {
        self.whole_started_over();
        error
    }

    fn whole_started_over(&self) {
        self.work.charge_decoding(DecodingWork::KeptStretchesRead {
            stretches: self.whole.pieces_a_read_crosses(0, self.whole.length()),
        });
        self.whole.start_over();
    }

    #[must_use]
    pub(crate) fn pieces_read_uncharged(&self, offset: u64, length: u64) -> u64 {
        self.whole
            .pieces_a_read_crosses(self.start.saturating_add(offset), length)
    }

    fn charged_read_within_the_whole(&self, offset: u64, wanted: usize) -> Result<u64, InputError> {
        let wanted_within = u64::try_from(wanted)
            .unwrap_or(u64::MAX)
            .min(self.length.saturating_sub(offset));
        self.work
            .charge_bytes_within_the_budget(ByteWork::Read, wanted_within)?;
        let pieces = self.pieces_read_uncharged(offset, wanted_within);
        if pieces > 0 {
            self.work
                .charge_decoding_within_the_budget(DecodingWork::KeptStretchesRead {
                    stretches: pieces,
                })?;
        }
        self.within_the_whole(offset, wanted)
    }

    fn within_the_whole(&self, offset: u64, wanted: usize) -> Result<u64, InputError> {
        let wanted = u64::try_from(wanted).unwrap_or(u64::MAX);
        let beyond_the_end = || InputError::BeyondTheEnd {
            offset,
            wanted,
            length: self.length,
        };
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(beyond_the_end());
        }
        self.start.checked_add(offset).ok_or_else(beyond_the_end)
    }
}

struct Held(Vec<u8>);

impl ObjectBytes for Held {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        Some(self.0.as_slice())
    }
}

struct Shared(Rc<HeldBytes>);

impl ObjectBytes for Shared {
    fn length(&self) -> u64 {
        self.0.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        Some(self.0.as_slice())
    }
}

struct ReadAgain<'o>(Rc<dyn ObjectBytes + 'o>);

impl ObjectBytes for ReadAgain<'_> {
    fn length(&self) -> u64 {
        self.0.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_again_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_again_at(offset, into)
    }

    fn pieces_a_read_crosses(&self, offset: u64, length: u64) -> u64 {
        self.0.pieces_a_read_crosses(offset, length)
    }

    fn bytes_held_to_join_it(&self) -> u64 {
        self.0.bytes_held_to_join_it()
    }

    fn start_over(&self) {
        self.0.start_over();
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        self.0.bytes_in_memory()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ReadThrough<'o>(Object<'o>);

    impl ObjectBytes for ReadThrough<'_> {
        fn length(&self) -> u64 {
            self.0.length()
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.0.read_at(offset, into)
        }

        fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.0.read_again_at(offset, into)
        }
    }

    struct WaitsInPlace(Vec<u8>);

    impl ObjectBytes for WaitsInPlace {
        fn length(&self) -> u64 {
            self.0.as_slice().length()
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.0.as_slice().read_at(offset, into)
        }
    }

    impl Regenerable for WaitsInPlace {
        fn release_reading_state(&self) {}

        fn most_reading_state_bytes(&self) -> u64 {
            0
        }

        fn waits_holding_only_its_place(&self) -> bool {
            true
        }
    }

    struct FirstReadOnly;

    impl ObjectBytes for FirstReadOnly {
        fn length(&self) -> u64 {
            4096
        }

        fn read_at(&self, _: u64, into: &mut [u8]) -> Result<(), InputError> {
            into.fill(7);
            Ok(())
        }

        fn read_again_at(&self, offset: u64, _: &mut [u8]) -> Result<(), InputError> {
            Err(InputError::Unreadable {
                offset,
                reason: std::io::Error::other("read again"),
            })
        }
    }

    #[test]
    fn an_object_metered_apart_is_still_read_as_often_as_before() {
        let required = WorkMeter::unlimited();
        let extra = WorkMeter::unlimited();
        let object = Object::borrowed(&FirstReadOnly, required.clone());
        let mut bytes = [0; 4096];

        let first = object.clone().metered_by(extra.clone());
        assert!(first.read_at(0, &mut bytes).is_ok());
        let again = object.read_again_and_metered_by(extra.clone());
        assert!(again.read_at(0, &mut bytes).is_err());
        assert!(
            again
                .metered_by(extra.clone())
                .read_at(0, &mut bytes)
                .is_err()
        );

        assert_eq!(required.spent(), 0);
        assert!(extra.spent() > 0);
    }

    #[test]
    fn a_window_of_a_regenerated_object_never_waits_in_place() {
        let whole = Object::regenerable(
            Box::new(WaitsInPlace(vec![7; 64])),
            WorkMeter::unlimited(),
            ReadingCharged::of_nothing(),
        );

        assert!(whole.waits_holding_only_its_place());
        assert!(!whole.window(8, 8).unwrap().waits_holding_only_its_place());
        assert!(!whole.onward_from(0).unwrap().waits_holding_only_its_place());
    }

    #[test]
    fn an_object_found_in_another_reads_what_lies_ahead_of_it_there_and_nothing_further() {
        let whole = Object::held((0..32).collect(), WorkMeter::unlimited());
        let outer = whole.window(4, 20).unwrap();
        let mut found = outer.onward_from(6).unwrap();
        assert!(found.bytes_ahead_where_it_was_found().is_none());
        found.note_the_mark_it_was_recognised_by(Some(2));
        assert!(found.bytes_ahead_where_it_was_found().is_none());

        found.note_the_object_it_was_found_in(&outer);
        found.note_the_mark_it_was_recognised_by(None);

        let ahead = found
            .clone()
            .read_again_and_metered_by(WorkMeter::unlimited())
            .bytes_ahead_where_it_was_found()
            .unwrap();
        let mut read = [0; 6];
        ahead.read_at(0, &mut read).unwrap();
        assert_eq!(read, [4, 5, 6, 7, 8, 9]);
        assert!(ahead.read_at(1, &mut read).is_err());
        assert!(ahead.bytes_ahead_where_it_was_found().is_none());
        let part = found.window(1, 2).unwrap();
        assert!(part.bytes_ahead_where_it_was_found().is_none());

        let elsewhere = Object::held(vec![0; 32], WorkMeter::unlimited());
        let mut elsewhere = elsewhere.window(6, 8).unwrap();
        elsewhere.note_the_object_it_was_found_in(&outer);
        assert!(elsewhere.bytes_ahead_where_it_was_found().is_none());
    }

    #[test]
    fn a_regenerated_object_read_again_charges_the_meter_of_the_read_that_asked_at_every_depth() {
        let captured = WorkMeter::unlimited();
        let source = Object::held(vec![7; 4096], captured.clone());
        let producer = ReadThrough(ReadThrough(source).into_object(captured.clone()));
        let regenerated = Object::regenerable(
            Box::new(producer),
            captured.clone(),
            ReadingCharged::of_nothing(),
        );
        let reader = WorkMeter::allowing(100);
        let again = regenerated.read_again_and_metered_by(reader.clone());

        let mut whole = vec![0; 4096];
        again.read_at(0, &mut whole).unwrap();

        assert_eq!(captured.spent(), 0);
        assert_eq!(reader.spent(), 12);
        assert_eq!(whole, vec![7; 4096]);
    }

    impl Regenerable for ReadThrough<'_> {
        fn release_reading_state(&self) {}

        fn most_reading_state_bytes(&self) -> u64 {
            0
        }
    }

    impl<'o> ReadThrough<'o> {
        fn into_object(self, work: WorkMeter) -> Object<'o> {
            Object::regenerable(Box::new(self), work, ReadingCharged::of_nothing())
        }
    }
}
