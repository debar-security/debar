use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};
use std::marker::PhantomData;

use crate::apple_disk_image::is_an_apple_disk_image;
use crate::beyond_the_reference::{contained_beyond_the_reference, read_beyond_the_reference};
use crate::byte_store::{Production, StoreError, released_unfinished};
use crate::byte_stream::ByteStream;
use crate::context::ModuleContext;
use crate::decoder_history::DecoderMemory;
use crate::disk_layouts::holds_at;
use crate::facts::Fact;
use crate::limits::Limit;
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

const DECODED_WINDOW_BYTES: usize = 64 * 1024;
pub const LARGEST_WRITE_PAST_A_LIMIT: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DamagedContent {
    ScannedUpToTheDamage,
    NotScanned,
}

pub trait DecodedStream<'o>: ByteStream<'o> {
    const LIMITS_CHECKED_EVERY: u64;

    fn damaged_at(&self) -> Option<u64>;

    fn read_to(&self) -> u64;

    fn damaged_content(&self) -> DamagedContent {
        DamagedContent::ScannedUpToTheDamage
    }

    fn what_is_damaged_follows_it(&self) -> bool {
        false
    }

    fn history_outgrown(&self) -> bool {
        false
    }

    fn ended_before(&self) -> Option<u64> {
        None
    }

    fn a_later_stream_starts_with() -> Option<&'static [u8]> {
        None
    }

    fn reading_every_stream(source: &Object<'o>, decoder_memory: DecoderMemory) -> Self {
        Self::from_the_start(source, decoder_memory)
    }
}

pub struct DecodedChild<'o, S> {
    source: Object<'o>,
    step: Step,
    stream: PhantomData<S>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Decoding,
    Damaged { at: u64 },
    DamagedUnlessADiskImage { at: u64 },
    LeftOver { from: u64, after: u64 },
    EveryStream { longer_than: u64 },
    Finished,
}

impl<'o, S> DecodedChild<'o, S> {
    pub const fn new(source: Object<'o>) -> Self {
        Self {
            source,
            step: Step::Decoding,
            stream: PhantomData,
        }
    }
}

impl<'o, S: DecodedStream<'o> + 'o> PartSource<'o> for DecodedChild<'o, S> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match self.step {
            Step::Finished => Ok(None),
            Step::Damaged { at } => {
                self.step = Step::Finished;
                Err(ModuleError::Damaged { at })
            }
            Step::DamagedUnlessADiskImage { at } => {
                self.step = Step::Finished;
                Ok(Some(ModuleOutput::Fact(Fact::BrokenUnlessOpenedAs {
                    kind: ObjectKind::AppleDiskImage,
                    at,
                })))
            }
            Step::LeftOver { from, after } => {
                self.step = self.what_is_left_over(from, after)?;
                self.next(context)
            }
            Step::EveryStream { longer_than } => {
                self.step = Step::Finished;
                Ok(self
                    .every_stream_beyond_the_reference(longer_than, context)?
                    .map(|bytes| decoded_part(bytes, FoundBy::DebarAlone)))
            }
            Step::Decoding => {
                self.step = Step::Finished;
                let Some(bytes) = self.decoded(context)? else {
                    return self.next(context);
                };
                Ok(Some(decoded_part(bytes, FoundBy::TheReference)))
            }
        }
    }
}

impl<'o, S: DecodedStream<'o> + 'o> DecodedChild<'o, S> {
    fn decoded(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        const { assert!(S::LIMITS_CHECKED_EVERY <= LARGEST_WRITE_PAST_A_LIMIT) };
        let mut stream = S::from_the_start(&self.source, context.decoder_memory());
        let mut production = context.produce()?;
        produce_into(
            &mut stream,
            production.as_mut(),
            first_check_past(context.room_to_decode(), S::LIMITS_CHECKED_EVERY),
        )?;
        let length = production.length();
        let damaged_at = stream.damaged_at();
        if let Some(from) = stream.ended_before() {
            self.step = Step::LeftOver {
                from,
                after: length,
            };
        }
        let damaged = match damaged_at {
            Some(at)
                if stream.what_is_damaged_follows_it() && is_an_apple_disk_image(&self.source)? =>
            {
                Step::DamagedUnlessADiskImage { at }
            }
            Some(at) => Step::Damaged { at },
            None => self.step,
        };
        if stream.history_outgrown() && production.kept_whole().is_ok() {
            context.reached_silently(Limit::LargestDecoderHistory);
        }
        let scanned = damaged_at.is_none()
            || stream.damaged_content() == DamagedContent::ScannedUpToTheDamage;
        if length == 0 || !scanned {
            self.step = damaged;
            return Ok(left_without_a_part(production));
        }
        if context.admit_a_part(length).is_err() {
            return Ok(left_without_a_part(production));
        }
        self.step = damaged;
        if let Some(accounts) = context.accounts() {
            accounts.scanned_window(ObjectWindow {
                offset: 0,
                length: damaged_at.map_or(stream.read_to(), |at| at.min(stream.read_to())),
            });
        }
        Ok(Some(PartBytes::Kept(production.finished())))
    }

    fn what_is_left_over(&self, from: u64, after: u64) -> Result<Step, InputError> {
        let Some(at) = first_byte_other_than_zero(&self.source, from)? else {
            return Ok(Step::Finished);
        };
        if is_an_apple_disk_image(&self.source)? {
            return Ok(Step::DamagedUnlessADiskImage { at });
        }
        let a_stream_follows = match S::a_later_stream_starts_with() {
            Some(mark) => holds_at(&self.source, at, mark)?,
            None => false,
        };
        Ok(if a_stream_follows {
            Step::EveryStream { longer_than: after }
        } else {
            Step::Damaged { at }
        })
    }

    fn every_stream_beyond_the_reference(
        &self,
        longer_than: u64,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let read = match beyond.no_place_beyond_the_reference() {
            Some(limit) => Err(ModuleError::Store(StoreError::Refused(limit))),
            None => self.every_stream(longer_than, &mut beyond),
        };
        let part = contained_beyond_the_reference(FoundBy::DebarAlone, read, &mut beyond)?;
        context.name_what_was_left_out_of(beyond);
        Ok(part.flatten())
    }

    fn every_stream(
        &self,
        longer_than: u64,
        beyond: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let source = read_beyond_the_reference(&self.source, beyond);
        let mut stream = S::reading_every_stream(&source, beyond.decoder_memory());
        let mut production = beyond.produce()?;
        produce_into(
            &mut stream,
            production.as_mut(),
            first_check_past(beyond.room_to_decode(), S::LIMITS_CHECKED_EVERY),
        )?;
        if stream.damaged_at().is_some() {
            beyond.reached_silently(Limit::DamagedStructure);
        }
        if stream.history_outgrown() && production.kept_whole().is_ok() {
            beyond.reached_silently(Limit::LargestDecoderHistory);
        }
        let length = production.length();
        if length <= longer_than || beyond.admit_a_part(length).is_err() {
            return Ok(left_without_a_part(production));
        }
        Ok(Some(PartBytes::Kept(production.finished())))
    }
}

const fn decoded_part(bytes: PartBytes<'_>, found_by: FoundBy) -> ModuleOutput<'_> {
    ModuleOutput::Part(Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    })
}

fn left_without_a_part<'o>(production: Box<dyn Production>) -> Option<PartBytes<'o>> {
    released_unfinished(production);
    None
}

fn produce_into<'o, S: ByteStream<'o>>(
    stream: &mut S,
    production: &mut dyn Production,
    most_produced: u64,
) -> Result<(), ModuleError> {
    let mut window = vec![0u8; DECODED_WINDOW_BYTES];
    while production.length() < most_produced {
        let room = usize::try_from(most_produced.saturating_sub(production.length()))
            .unwrap_or(usize::MAX)
            .min(window.len());
        let Some(into) = window.get_mut(..room) else {
            break;
        };
        let made = stream.next_bytes(into, &*production)?;
        let Some(fresh) = into.get(..made).filter(|fresh| !fresh.is_empty()) else {
            break;
        };
        production.write(fresh)?;
    }
    Ok(())
}

fn first_byte_other_than_zero(source: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
    let mut window = vec![0u8; DECODED_WINDOW_BYTES];
    let mut at = from;
    while at < source.length() {
        let take = usize::try_from(source.length().saturating_sub(at))
            .unwrap_or(usize::MAX)
            .min(window.len());
        let Some(read) = window.get_mut(..take) else {
            break;
        };
        source.read_at(at, read)?;
        if let Some(zeros) = read.iter().position(|byte| *byte != 0) {
            return Ok(Some(
                at.saturating_add(u64::try_from(zeros).unwrap_or(u64::MAX)),
            ));
        }
        at = at.saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
    }
    Ok(None)
}

fn first_check_past(room: Option<u64>, checked_every: u64) -> u64 {
    room.map_or(u64::MAX, |room| {
        room.checked_div(checked_every)
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_mul(checked_every)
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::BoundedMemory;
    use crate::byte_store::{ByteStore, ProducedInMemory};
    use crate::bzip2::WrittenOut;
    use crate::context::{ContextOfTheObject, ScannedFor, WorkBeyondTheReference};
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::{Reached, Room};
    use crate::xz::Unpacked;

    const FIVE_BYTES_IN_BZIP2: &[u8] = b"BZh91AY&SY\xb29\x0b\xdd\x00\x00\x00\x01\x80\x01 \x1c\x00 \x00!\x83A\x9a\x02\x5cqw$S\x85\x09\x0b#\x90\xbd\xd0";
    const A_HUNDRED_THOUSAND_BYTES_IN_BZIP2: &[u8] = b"BZh91AY&SYCQ\xd9\xf5\x00\x00\xc6\x11\x00\x84\x00 \x00\x00\x08 \x000\xcc\x05)\xa7\x18B\xd8\x10\xbc]\xc9\x14\xe1BA\x0dGg\xd4";
    const FIVE_BYTES_IN_XZ: &[u8] = b"\xfd7zXZ\x00\x00\x01i\x22\xde6\x02\x00!\x01\x16\x00\x00\x00t/\xe5\xa3\x01\x00\x04first\x00\x00\x00\x00W\xeeq\x92\x00\x01\x19\x05\xbc\xe8\xec\xcb\x90B\x99\x0d\x01\x00\x00\x00\x00\x01YZ";
    const XZ_WHOSE_TWO_FILTERS_HOLD_A_HISTORY: &[u8] = b"\xfd7zXZ\x00\x00\x01i\x22\xde6\x03\x02\x03\x01\x03\x04\x00!\x01\x16\x00\x00\xfd\x9f\x1d\x8e\xe0?\xff\x009]\x00\x00\x00RP\x0a\xa0\xef\x9cT\xaa\x09\xdf\xd5\x01\xd3\xad\x98\xe2\x0b\xe0Yd\xf4\x0c\x83\x08\xd5\x5cE\x8f\xebL\x1b\xc8M\x03\xb4jH^:\xb7\xef\xd5e\xa9\xf7\xe0'\x9dI\xea\xed\x97\xd9\xf2*\x00\x00\x00\x00\xf0\x22\x17\xe8\x00\x01U\x80\x80\x01\x00\x00\x07!k\xc2>0\x0d\x8b\x02\x00\x00\x00\x00\x01YZ";
    const WHERE_THE_REFERENCE_STOPS_READING_XZ: usize = 262_144;

    struct InMemory;

    impl ByteStore for InMemory {
        fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
            Ok(Box::new(ProducedInMemory::default()))
        }

        fn memory_it_can_give_back(&self) -> u64 {
            0
        }

        fn give_back_memory(&self, _bytes: u64) {}
    }

    struct ExtraWork(WorkMeter);

    impl WorkBeyondTheReference for ExtraWork {
        fn meter(&self) -> WorkMeter {
            self.0.clone()
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Seen {
        Part(FoundBy, u64),
        Damaged(u64),
        DamagedUnlessADiskImage(u64),
    }

    #[derive(Default)]
    struct Surroundings {
        largest_file: Option<u64>,
        no_place_because: Option<Limit>,
        content_of_the_reference_alone: bool,
    }

    struct Decoded {
        seen: Vec<Seen>,
        reached: Vec<Reached>,
        work: u64,
        extra_work: u64,
    }

    fn decoded<S>(contents: Vec<u8>, surroundings: &Surroundings) -> Decoded
    where
        S: DecodedStream<'static> + 'static,
    {
        let (work, extra_work) = (WorkMeter::unlimited(), ExtraWork(WorkMeter::unlimited()));
        let held = ProducedBytesHeld::default();
        let mut context = ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: surroundings.largest_file,
                    scan_bytes_left: None,
                    files_left: None,
                },
                room_to_produce: 0,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: crate::DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: 0,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: false,
                current_kind: ObjectKind::Bzip2,
                text_normalised_in_pieces_of: None,
            },
            None,
            work.clone(),
            &held,
            &crate::DecoderHistoryHeld::default(),
            &BoundedMemory::default(),
        )
        .keeping_produced_bytes_in(&InMemory)
        .keeping_bytes_beyond_the_reference_in(&InMemory)
        .reading_beyond_the_reference_within(BoundedMemory::default())
        .leaving_no_place_beyond_the_reference(surroundings.no_place_because);
        if !surroundings.content_of_the_reference_alone {
            context = context
                .metering_work_beyond_the_reference_by(&extra_work)
                .scanned_for(ScannedFor::NativeMode);
        }
        let mut child = DecodedChild::<S>::new(Object::held(contents, work.clone()));
        let mut seen = Vec::new();
        loop {
            match child.next(&mut context) {
                Ok(Some(ModuleOutput::Part(Part {
                    bytes: PartBytes::Kept(bytes),
                    role: PartRole::Child { found_by, .. },
                }))) => seen.push(Seen::Part(found_by, bytes.length())),
                Ok(Some(ModuleOutput::Fact(Fact::BrokenUnlessOpenedAs { at, .. }))) => {
                    seen.push(Seen::DamagedUnlessADiskImage(at));
                }
                Ok(Some(_)) => panic!("neither a part nor damage"),
                Ok(None) => break,
                Err(ModuleError::Damaged { at }) => seen.push(Seen::Damaged(at)),
                Err(failure) => panic!("{failure:?}"),
            }
        }
        Decoded {
            seen,
            reached: context.into_refusals(),
            work: work.spent(),
            extra_work: extra_work.0.spent(),
        }
    }

    fn two_bzip2_streams() -> Vec<u8> {
        [FIVE_BYTES_IN_BZIP2, A_HUNDRED_THOUSAND_BYTES_IN_BZIP2].concat()
    }

    fn as_offset(length: usize) -> u64 {
        u64::try_from(length).unwrap()
    }

    const FIRST_STREAM_ALONE: Seen = Seen::Part(FoundBy::TheReference, 5);

    #[test]
    fn reading_every_stream_costs_the_scans_own_work_nothing() {
        let every = decoded::<WrittenOut<'static>>(two_bzip2_streams(), &Surroundings::default());
        let alone = decoded::<WrittenOut<'static>>(
            two_bzip2_streams(),
            &Surroundings {
                content_of_the_reference_alone: true,
                ..Surroundings::default()
            },
        );

        assert_eq!(
            every.seen,
            [FIRST_STREAM_ALONE, Seen::Part(FoundBy::DebarAlone, 100_005)]
        );
        assert_eq!(every.work, alone.work);
        assert!(every.extra_work > 0);
    }

    #[test]
    fn every_stream_longer_than_the_largest_file_is_left_out_and_named() {
        let decoded = decoded::<WrittenOut<'static>>(
            two_bzip2_streams(),
            &Surroundings {
                largest_file: Some(1_000),
                ..Surroundings::default()
            },
        );

        assert_eq!(decoded.seen, [FIRST_STREAM_ALONE]);
        assert_eq!(
            decoded.reached,
            [Reached::BeyondTheReference(Limit::LargestFile)]
        );
    }

    #[test]
    fn every_stream_is_not_read_where_extra_content_has_no_place() {
        let decoded = decoded::<WrittenOut<'static>>(
            two_bzip2_streams(),
            &Surroundings {
                no_place_because: Some(Limit::ExtraFiles),
                ..Surroundings::default()
            },
        );

        assert_eq!(decoded.seen, [FIRST_STREAM_ALONE]);
        assert_eq!(
            decoded.reached,
            [Reached::BeyondTheReference(Limit::ExtraFiles)]
        );
        assert_eq!(decoded.extra_work, 0);
    }

    #[test]
    fn a_later_stream_whose_history_is_too_large_is_named() {
        let mut contents = FIVE_BYTES_IN_XZ.to_vec();
        contents.resize(WHERE_THE_REFERENCE_STOPS_READING_XZ, 0);
        contents.extend_from_slice(XZ_WHOSE_TWO_FILTERS_HOLD_A_HISTORY);

        let decoded = decoded::<Unpacked<'static>>(contents, &Surroundings::default());

        assert_eq!(decoded.seen, [FIRST_STREAM_ALONE]);
        assert_eq!(
            decoded.reached,
            [Reached::BeyondTheReference(Limit::LargestDecoderHistory)]
        );
    }

    #[test]
    fn a_disk_image_with_bytes_behind_its_first_stream_is_damaged_only_as_a_compressed_file() {
        let mut trailer = b"koly".to_vec();
        trailer.resize(512, 0);

        let decoded = decoded::<WrittenOut<'static>>(
            [FIVE_BYTES_IN_BZIP2, &trailer].concat(),
            &Surroundings::default(),
        );

        assert_eq!(
            decoded.seen,
            [
                FIRST_STREAM_ALONE,
                Seen::DamagedUnlessADiskImage(as_offset(FIVE_BYTES_IN_BZIP2.len()))
            ]
        );
    }

    #[test]
    fn bytes_that_only_begin_like_a_stream_are_damage() {
        let decoded = decoded::<WrittenOut<'static>>(
            [FIVE_BYTES_IN_BZIP2, b"BZ, and no stream"].concat(),
            &Surroundings::default(),
        );

        assert_eq!(
            decoded.seen,
            [
                FIRST_STREAM_ALONE,
                Seen::Damaged(as_offset(FIVE_BYTES_IN_BZIP2.len()))
            ]
        );
    }
}
