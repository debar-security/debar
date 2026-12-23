use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, write_within};
use crate::module::ModuleError;
use crate::object::Object;

pub const SOURCE_READ_BYTES: u64 = 64 * 1024;

pub trait Pull {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pulled<E> {
    More,
    Ended(E),
}

pub trait PullToAnEnding {
    type Ending;

    fn pull_on(&mut self, into: &mut Vec<u8>) -> Result<Pulled<Self::Ending>, InputError>;
}

impl<P: Pull + ?Sized> PullToAnEnding for P {
    type Ending = ();

    fn pull_on(&mut self, into: &mut Vec<u8>) -> Result<Pulled<()>, InputError> {
        Ok(if self.pull(into)? {
            Pulled::More
        } else {
            Pulled::Ended(())
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PulledInto<E> {
    pub length: u64,
    pub ending: E,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    First,
    Again,
}

pub struct WindowSource<'o> {
    object: Object<'o>,
    at: u64,
    end: u64,
    reading: Reading,
}

impl<'o> WindowSource<'o> {
    pub fn new(object: Object<'o>, offset: u64, length: u64, reading: Reading) -> Self {
        Self {
            object,
            at: offset,
            end: offset.saturating_add(length),
            reading,
        }
    }
}

impl Pull for WindowSource<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let wanted = self.end.saturating_sub(self.at).min(SOURCE_READ_BYTES);
        if wanted == 0 {
            return Ok(false);
        }
        let held = into.len();
        into.resize(held.saturating_add(usize::try_from(wanted).unwrap_or(0)), 0);
        let fresh = into.get_mut(held..).unwrap_or_default();
        match self.reading {
            Reading::First => self.object.read_at(self.at, fresh)?,
            Reading::Again => self.object.read_again_at(self.at, fresh)?,
        }
        self.at = self.at.saturating_add(wanted);
        Ok(true)
    }
}

pub fn pull_into<S: PullToAnEnding + ?Sized>(
    source: &mut S,
    production: &mut dyn Production,
    most_written: u64,
) -> Result<PulledInto<S::Ending>, ModuleError> {
    let mut length = 0u64;
    let mut fresh = Vec::new();
    loop {
        if let Pulled::Ended(ending) = source.pull_on(&mut fresh)? {
            return Ok(PulledInto { length, ending });
        }
        length = length.saturating_add(fresh.as_slice().length());
        write_within(production, &fresh, most_written)?;
        fresh.clear();
    }
}

pub type PullFactory<'o> = Box<dyn Fn() -> Box<dyn Pull + 'o> + 'o>;
