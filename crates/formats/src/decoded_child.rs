use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};
use std::marker::PhantomData;

use crate::apple_disk_image::is_an_apple_disk_image;
use crate::byte_store::{Production, released_unfinished};
use crate::byte_stream::ByteStream;
use crate::context::ModuleContext;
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

    fn padding_from(&self) -> Option<u64> {
        None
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
    Padding { from: u64 },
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
            Step::Padding { from } => {
                self.step = Step::Finished;
                if zeros_to_the_end(&self.source, from)? {
                    Ok(None)
                } else {
                    Err(ModuleError::Damaged { at: from })
                }
            }
            Step::Decoding => {
                self.step = Step::Finished;
                let Some(bytes) = self.decoded(context)? else {
                    return self.next(context);
                };
                Ok(Some(ModuleOutput::Part(Part {
                    bytes,
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::TheReference,
                    },
                })))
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
        if let Some(from) = stream.padding_from() {
            self.step = Step::Padding { from };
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

fn zeros_to_the_end(source: &Object<'_>, from: u64) -> Result<bool, InputError> {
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
        if read.iter().any(|byte| *byte != 0) {
            return Ok(false);
        }
        at = at.saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
    }
    Ok(true)
}

fn first_check_past(room: Option<u64>, checked_every: u64) -> u64 {
    room.map_or(u64::MAX, |room| {
        room.checked_div(checked_every)
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_mul(checked_every)
    })
}
