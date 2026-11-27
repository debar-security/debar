use std::marker::PhantomData;

use crate::context::ModuleContext;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
use crate::object::Object;
use crate::regenerated::{ByteStream, Gathered, Regenerated, gather};

const OUTPUT_CHECKED_EVERY: u64 = 8192;

pub trait DecodedStream<'o>: ByteStream<'o> {
    fn damaged_at(&self) -> Option<u64>;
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
        let mut stream = S::from_the_start(&self.source);
        let gathered = gather(
            &mut stream,
            first_check_past(room_for_the_child(context)),
            context.room_to_produce(),
        )?;
        let length = gathered.length();
        if length == 0 {
            if let Some(at) = stream.damaged_at() {
                self.step = Step::Damaged { at };
            }
            return Ok(None);
        }
        if context.admit(length).is_err() {
            return Ok(None);
        }
        if let Some(at) = stream.damaged_at() {
            self.step = Step::Damaged { at };
        }
        Ok(Some(match gathered {
            Gathered::Held(bytes) => PartBytes::Produced(bytes),
            Gathered::Measured(length) => {
                PartBytes::Regenerable(Box::new(Regenerated::<S>::new(self.source.clone(), length)))
            }
        }))
    }
}

fn room_for_the_child(context: &ModuleContext) -> Option<u64> {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) => Some(largest.min(left)),
        (largest, left) => largest.or(left),
    }
}

fn first_check_past(room: Option<u64>) -> u64 {
    room.map_or(u64::MAX, |room| {
        room.checked_div(OUTPUT_CHECKED_EVERY)
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_mul(OUTPUT_CHECKED_EVERY)
    })
}
