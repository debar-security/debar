use std::io;

use debar_platform::input as gate;

pub struct StandardInputAtStart(Result<(), io::Error>);

pub struct StandardInput(pub(crate) Result<gate::StandardInput, io::Error>);

#[must_use]
pub fn standard_input_at_start() -> StandardInputAtStart {
    StandardInputAtStart(gate::standard_input().map(drop))
}

impl StandardInputAtStart {
    #[must_use]
    pub fn taken(self) -> StandardInput {
        StandardInput(self.0.and_then(|()| gate::standard_input()))
    }
}
