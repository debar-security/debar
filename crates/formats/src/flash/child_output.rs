use crate::byte_store::{DiscardedOutput, Production};
use crate::context::ModuleContext;
use crate::module::{ModuleError, PartBytes};
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    Written,
    RefusedByALimit,
}

pub struct ChildOutput {
    production: Box<dyn Production>,
    body_starts_at: u64,
    body_length: u64,
}

impl ChildOutput {
    pub fn start(context: &ModuleContext, header: &[u8]) -> Result<Self, ModuleError> {
        let mut production = context.produce()?;
        production.write(header)?;
        Ok(Self {
            body_starts_at: production.length(),
            production,
            body_length: 0,
        })
    }

    pub fn kept_so_far(&self) -> &dyn Production {
        self.production.as_ref()
    }

    pub const fn body_starts_at(&self) -> u64 {
        self.body_starts_at
    }

    pub fn take(
        &mut self,
        step: &[u8],
        file: &Object<'_>,
        context: &mut ModuleContext,
    ) -> Result<Taken, ModuleError> {
        if step.is_empty() {
            return Ok(Taken::Written);
        }
        let step_length = u64::try_from(step.len()).unwrap_or(u64::MAX);
        let needed = self.production.length().saturating_add(step_length);
        if context.admit(needed).is_err() {
            DiscardedOutput::charging(file.work()).discard(step_length)?;
            return Ok(Taken::RefusedByALimit);
        }
        self.production.write(step)?;
        self.body_length = self.body_length.saturating_add(step_length);
        Ok(Taken::Written)
    }

    pub const fn body_length(&self) -> u64 {
        self.body_length
    }

    pub fn finished(self) -> PartBytes<'static> {
        PartBytes::Kept(self.production.finished())
    }
}
