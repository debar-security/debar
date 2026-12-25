use debar_matching::DecodingWork;
use debar_platform::input::InputError;

use crate::object::Object;
use crate::ppmd_model::{Choice, StateRecord, SymbolCoding, UnmaskedStates};
use crate::ppmd_units::{Steps, Stop};

const STEPS_FOR_A_RUN_STARTED: u32 = 40;
const STEPS_CHARGED_TOGETHER: u32 = 4096;

pub enum CoderStop {
    Broken,
    Input(InputError),
}

impl From<InputError> for CoderStop {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

pub trait RangeCoding {
    fn code_and_range(&mut self) -> (u32, &mut u32);
    fn narrowed(&mut self, start: u32, size: u32);
    fn normalised(&mut self) -> Result<(), CoderStop>;
    fn below_the_bound(&mut self, probability: u32) -> Result<bool, CoderStop>;
}

pub struct Charging<'c, 'o> {
    packed: &'c Object<'o>,
    uncharged: u32,
    refused: Option<InputError>,
}

impl<'c, 'o> Charging<'c, 'o> {
    pub const fn new(packed: &'c Object<'o>) -> Self {
        Self {
            packed,
            uncharged: STEPS_FOR_A_RUN_STARTED,
            refused: None,
        }
    }

    #[cold]
    #[inline(never)]
    fn charged(&mut self) -> Result<(), Stop> {
        let steps = u64::from(std::mem::take(&mut self.uncharged));
        self.packed
            .charge_decoding(DecodingWork::Ppmd { symbols: 0, steps })
            .map_err(|error| self.refused_with(error))
    }

    fn refused_with(&mut self, error: InputError) -> Stop {
        self.refused = Some(error);
        Stop::Refused
    }

    pub fn finished(self, symbols: usize) -> Result<(), InputError> {
        if let Some(error) = self.refused {
            return Err(error);
        }
        self.packed.charge_decoding(DecodingWork::Ppmd {
            symbols: u64::try_from(symbols).unwrap_or(u64::MAX),
            steps: u64::from(self.uncharged),
        })
    }
}

impl Steps for Charging<'_, '_> {
    #[inline]
    fn take(&mut self, steps: u32) -> Result<(), Stop> {
        self.uncharged = self.uncharged.wrapping_add(steps);
        if self.uncharged >= STEPS_CHARGED_TOGETHER {
            return self.charged();
        }
        Ok(())
    }
}

pub struct Decoding<'c, 'o, C> {
    pub coder: C,
    charging: Charging<'c, 'o>,
}

impl<'c, 'o, C: RangeCoding> Decoding<'c, 'o, C> {
    pub const fn new(coder: C, packed: &'c Object<'o>) -> Self {
        Self {
            coder,
            charging: Charging::new(packed),
        }
    }

    pub fn charged_for(self, decoded: usize) -> Result<(), InputError> {
        self.charging.finished(decoded.saturating_add(1))
    }

    #[inline]
    fn stopped(charging: &mut Charging<'_, '_>, stop: CoderStop) -> Stop {
        match stop {
            CoderStop::Broken => Stop::Broken,
            CoderStop::Input(error) => charging.refused_with(error),
        }
    }

    #[inline]
    fn normalised(&mut self) -> Result<(), Stop> {
        self.coder
            .normalised()
            .map_err(|stop| Self::stopped(&mut self.charging, stop))
    }

    #[inline]
    fn threshold(&mut self, total: u32) -> Result<u32, Stop> {
        let (code, range) = self.coder.code_and_range();
        *range = range.checked_div(total).ok_or(Stop::Broken)?;
        let threshold = code.checked_div(*range).ok_or(Stop::Broken)?;
        if threshold >= total {
            return Err(Stop::Broken);
        }
        Ok(threshold)
    }
}

impl<C> Steps for Decoding<'_, '_, C> {
    #[inline]
    fn take(&mut self, steps: u32) -> Result<(), Stop> {
        self.charging.take(steps)
    }
}

impl<C: RangeCoding> SymbolCoding for Decoding<'_, '_, C> {
    #[inline]
    fn one_of_two(&mut self, _symbol: u8, probability: u32) -> Result<bool, Stop> {
        self.coder
            .below_the_bound(probability)
            .map_err(|stop| Self::stopped(&mut self.charging, stop))
    }

    #[inline]
    fn among_all(&mut self, states: &[StateRecord], total: u32) -> Result<Choice, Stop> {
        let threshold = self.threshold(total)?;
        let (first, others) = states.split_first().ok_or(Stop::Broken)?;
        let frequency_of_the_first = u32::from(first[1]);
        if threshold < frequency_of_the_first {
            self.coder.narrowed(0, frequency_of_the_first);
            self.normalised()?;
            return Ok(Choice::Found(0));
        }
        let mut left = threshold.wrapping_sub(frequency_of_the_first);
        let mut found = None;
        for (index, state) in (1usize..).zip(others) {
            let frequency = u32::from(state[1]);
            if left < frequency {
                found = Some((index, frequency));
                break;
            }
            left = left.wrapping_sub(frequency);
        }
        let below = threshold.wrapping_sub(left);
        let Some((index, frequency)) = found else {
            self.coder.narrowed(below, total.wrapping_sub(below));
            return Ok(Choice::Escaped);
        };
        self.coder.narrowed(below, frequency);
        self.normalised()?;
        Ok(Choice::Found(index))
    }

    #[inline]
    fn among_the_unmasked(&mut self, unmasked: &UnmaskedStates<'_>) -> Result<Choice, Stop> {
        let threshold = self.threshold(unmasked.total)?;
        if threshold >= unmasked.frequencies {
            self.coder.narrowed(
                unmasked.frequencies,
                unmasked.total.wrapping_sub(unmasked.frequencies),
            );
            return Ok(Choice::Escaped);
        }
        let found = unmasked.holding(threshold).ok_or(Stop::Broken)?;
        self.coder.narrowed(found.below, found.frequency);
        self.normalised()?;
        Ok(Choice::Found(found.index))
    }

    #[inline]
    fn after_an_escape(&mut self) -> Result<(), Stop> {
        self.normalised()
    }
}
