use debar_platform::input::InputError;

use crate::limits::Limit;
use crate::module::ModuleError;

#[derive(Debug)]
pub enum Stopped {
    AtTheEndOfTheInput,
    AtDamage,
    By(ModuleError),
}

impl From<ModuleError> for Stopped {
    fn from(error: ModuleError) -> Self {
        Self::By(error)
    }
}

impl From<InputError> for Stopped {
    fn from(error: InputError) -> Self {
        Self::By(error.into())
    }
}

impl From<Limit> for Stopped {
    fn from(limit: Limit) -> Self {
        Self::By(crate::byte_store::StoreError::Refused(limit).into())
    }
}
