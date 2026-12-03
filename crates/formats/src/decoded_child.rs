use std::marker::PhantomData;

use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
use crate::object::Object;
use crate::regenerated::{ByteStream, Gathered, Regenerated, gather};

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

    fn history_outgrown(&self) -> bool {
        false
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
            Step::Decoding => {
                self.step = Step::Finished;
                let Some(bytes) = self.decoded(context)? else {
                    return self.next(context);
                };
                Ok(Some(ModuleOutput::Part(Part {
                    bytes,
                    role: PartRole::Child { kind: None },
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
        let largest_history = context.largest_decoder_history();
        let mut stream = S::from_the_start(&self.source, largest_history);
        let gathered = gather(
            &mut stream,
            first_check_past(context.room_to_decode(), S::LIMITS_CHECKED_EVERY),
            context.room_to_produce_a_part(),
        )?;
        let length = gathered.length();
        let damaged_at = stream.damaged_at();
        if stream.history_outgrown() {
            context.reached_silently(Limit::LargestDecoderHistory);
        }
        let scanned = damaged_at.is_none()
            || stream.damaged_content() == DamagedContent::ScannedUpToTheDamage;
        if length == 0 || !scanned {
            if let Some(at) = damaged_at {
                self.step = Step::Damaged { at };
            }
            return Ok(None);
        }
        if context.admit(length).is_err() {
            return Ok(None);
        }
        if let Some(at) = damaged_at {
            self.step = Step::Damaged { at };
        }
        Ok(Some(match gathered {
            Gathered::Held(bytes) => PartBytes::Produced(bytes),
            Gathered::Measured(length) => PartBytes::Regenerable(Box::new(Regenerated::<S>::new(
                self.source.clone(),
                largest_history,
                length,
            ))),
        }))
    }
}

fn first_check_past(room: Option<u64>, checked_every: u64) -> u64 {
    room.map_or(u64::MAX, |room| {
        room.checked_div(checked_every)
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_mul(checked_every)
    })
}
