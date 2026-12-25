use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};
use std::marker::PhantomData;

use crate::apple_disk_image::is_an_apple_disk_image;
use crate::beyond_the_reference::{contained_beyond_the_reference, read_beyond_the_reference};
use crate::byte_store::{Production, StoreError, released_unfinished};
use crate::byte_stream::ByteStream;
use crate::context::ModuleContext;
use crate::decoder_history::DecoderMemory;
use crate::facts::Fact;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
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

fn holds_at(source: &Object<'_>, at: u64, mark: &[u8]) -> Result<bool, InputError> {
    let length = u64::try_from(mark.len()).unwrap_or(u64::MAX);
    if source.length().saturating_sub(at) < length {
        return Ok(false);
    }
    let mut read = vec![0u8; mark.len()];
    source.read_at(at, &mut read)?;
    Ok(read == mark)
}

fn first_check_past(room: Option<u64>, checked_every: u64) -> u64 {
    room.map_or(u64::MAX, |room| {
        room.checked_div(checked_every)
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_mul(checked_every)
    })
}
