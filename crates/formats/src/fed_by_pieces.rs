use debar_matching::WorkMeter;
use debar_platform::input::InputError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Went<A> {
    WantsInput,
    HandsOver,
    Answers(Answered<A>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answered<A> {
    pub answer: A,
    pub used: u32,
    pub made: u32,
}

#[derive(Debug)]
pub enum NotDecoded {
    Input(InputError),
    OutOfMemory,
}

impl From<InputError> for NotDecoded {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

pub trait FedByPieces {
    type Answer: Copy;

    fn begin_a_call(&mut self, room: u32, work: &WorkMeter);

    fn take_in(&mut self, piece: &[u8]);

    fn bytes_to_grow_by(&self) -> u64;

    fn grow(&mut self) -> Result<(), NotDecoded>;

    fn go_on(
        &mut self,
        follows: u32,
        output: &mut Vec<u8>,
    ) -> Result<Went<Self::Answer>, NotDecoded>;
}
