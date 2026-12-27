pub const PADDING_AFTER_THE_BITS: usize = 8;
const FEWEST_BITS_HELD: usize = 56;

struct Transition {
    from: u16,
    bits: u8,
}

fn transition<const STATES: usize>(reduced: u16) -> Option<Transition> {
    let states = u16::try_from(STATES).ok()?;
    let bits = states.ilog2().checked_sub(reduced.checked_ilog2()?)?;
    Some(Transition {
        from: reduced.checked_shl(bits)?.checked_sub(states)?,
        bits: u8::try_from(bits).ok()?,
    })
}

fn for_every_state<const STATES: usize>(
    weights: &[u16],
    mut take: impl FnMut(usize, Transition),
) -> Option<()> {
    let sum = weights
        .iter()
        .fold(0usize, |sum, weight| sum.wrapping_add(usize::from(*weight)));
    if sum != STATES {
        return None;
    }
    for (symbol, weight) in weights.iter().enumerate() {
        for reduced in *weight..weight.checked_mul(2)? {
            take(symbol, transition::<STATES>(reduced)?);
        }
    }
    Some(())
}

#[derive(Clone, Copy, Default)]
struct LiteralState {
    from: u16,
    bits: u8,
    literal: u8,
}

pub struct LiteralStates<const STATES: usize>([LiteralState; STATES]);

impl<const STATES: usize> LiteralStates<STATES> {
    pub fn of(weights: &[u16]) -> Option<Self> {
        let mut table = Self([LiteralState::default(); STATES]);
        let mut slots = table.0.iter_mut();
        for_every_state::<STATES>(weights, |symbol, next| {
            if let Some(slot) = slots.next() {
                *slot = LiteralState {
                    from: next.from,
                    bits: next.bits,
                    literal: u8::try_from(symbol).unwrap_or(0),
                };
            }
        })?;
        Some(table)
    }

    pub fn decode<const STREAMS: usize>(
        &self,
        states: &mut [u16; STREAMS],
        bits: &mut BitsFromTheEnd,
        padded_payload: &[u8],
        into: &mut [u8; STREAMS],
    ) -> Option<()> {
        let mut held = bits.held(padded_payload)?;
        for (state, slot) in states.iter_mut().zip(into) {
            let entry = self.0.get(usize::from(*state))?;
            *slot = entry.literal;
            *state = entry.from.wrapping_add(held.next(entry.bits));
        }
        bits.used(&held)
    }
}

#[derive(Clone, Copy, Default)]
struct ValueState {
    base: u32,
    from: u16,
    bits: u8,
    extra_bits: u8,
}

pub struct ValueStates<const STATES: usize>([ValueState; STATES]);

impl<const STATES: usize> ValueStates<STATES> {
    pub fn of(weights: &[u16], extra_bits: fn(usize) -> u8) -> Option<Self> {
        let mut table = Self([ValueState::default(); STATES]);
        let mut slots = table.0.iter_mut();
        let mut base = 0u32;
        let mut base_symbol = 0usize;
        for_every_state::<STATES>(weights, |symbol, next| {
            while base_symbol < symbol {
                let values = 1u32.wrapping_shl(u32::from(extra_bits(base_symbol)));
                base = base.wrapping_add(values);
                base_symbol = base_symbol.wrapping_add(1);
            }
            if let Some(slot) = slots.next() {
                *slot = ValueState {
                    base,
                    from: next.from,
                    bits: next.bits,
                    extra_bits: extra_bits(symbol),
                };
            }
        })?;
        Some(table)
    }

    pub fn decode(&self, state: &mut u16, held: &mut HeldBits) -> Option<u32> {
        let entry = self.0.get(usize::from(*state))?;
        *state = entry.from.wrapping_add(held.next(entry.bits));
        Some(
            entry
                .base
                .wrapping_add(u32::from(held.next(entry.extra_bits))),
        )
    }
}

pub struct BitsFromTheEnd {
    left: usize,
}

impl BitsFromTheEnd {
    pub fn of(payload: &[u8], unused_bits: u32) -> Option<Self> {
        let unused = usize::try_from(unused_bits).ok()?;
        let highest = payload.last().copied().unwrap_or(0);
        if highest.leading_zeros() < unused_bits {
            return None;
        }
        Some(Self {
            left: payload.len().checked_mul(8)?.checked_sub(unused)?,
        })
    }

    pub fn held(&self, padded_payload: &[u8]) -> Option<HeldBits> {
        let first_byte = self.left.saturating_sub(FEWEST_BITS_HELD) / 8;
        let count = self.left.wrapping_sub(first_byte.wrapping_mul(8));
        let word = padded_payload
            .get(first_byte..)?
            .first_chunk::<PADDING_AFTER_THE_BITS>()?;
        let unused_above = u32::try_from(64usize.checked_sub(count)?).ok()?;
        Some(HeldBits {
            highest_first: u64::from_le_bytes(*word)
                .checked_shl(unused_above)
                .unwrap_or(0),
            taken: 0,
        })
    }

    pub fn used(&mut self, held: &HeldBits) -> Option<()> {
        self.left = self.left.checked_sub(usize::try_from(held.taken).ok()?)?;
        Some(())
    }
}

pub struct HeldBits {
    highest_first: u64,
    taken: u32,
}

impl HeldBits {
    fn next(&mut self, count: u8) -> u16 {
        let count = u32::from(count);
        let [low, high, ..] = self
            .highest_first
            .wrapping_shr(1)
            .wrapping_shr(63u32.wrapping_sub(count))
            .to_le_bytes();
        self.highest_first = self.highest_first.wrapping_shl(count);
        self.taken = self.taken.wrapping_add(count);
        u16::from_le_bytes([low, high])
    }
}
