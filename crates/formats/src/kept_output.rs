use std::rc::Rc;

use debar_platform::input::ObjectBytes;

use crate::byte_store::{Production, StoreError, released_unfinished};
use crate::limits::Limit;
use crate::module::ModuleError;

pub struct KeptOutput {
    production: Option<Box<dyn Production>>,
    refused: Option<Limit>,
    length: u64,
}

impl KeptOutput {
    pub fn into(production: Result<Box<dyn Production>, StoreError>) -> Result<Self, ModuleError> {
        let (production, refused) = match production {
            Ok(production) => (Some(production), None),
            Err(StoreError::Refused(limit)) => (None, Some(limit)),
            Err(fault) => return Err(fault.into()),
        };
        Ok(Self {
            production,
            refused,
            length: 0,
        })
    }

    pub const fn length(&self) -> u64 {
        self.length
    }

    pub const fn refused(&self) -> Option<Limit> {
        self.refused
    }

    pub fn producing(&self) -> Option<&dyn Production> {
        self.production.as_deref()
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        self.length = self.length.saturating_add(bytes.length());
        let Some(production) = &mut self.production else {
            return Ok(());
        };
        match production.write(bytes) {
            Ok(()) => Ok(()),
            Err(StoreError::Refused(limit)) => {
                self.refused = Some(limit);
                if let Some(production) = self.production.take() {
                    released_unfinished(production);
                }
                Ok(())
            }
            Err(fault) => Err(fault.into()),
        }
    }

    pub fn finished(self) -> Option<Rc<dyn ObjectBytes>> {
        self.production.map(Production::finished)
    }

    pub fn dropped(self) {
        if let Some(production) = self.production {
            released_unfinished(production);
        }
    }
}
