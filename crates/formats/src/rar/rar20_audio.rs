use crate::rar::rar20_tables::MOST_CHANNELS;

const SIGNALS: usize = 5;
const CHANGES_REMEMBERED: usize = 4;
const WEIGHTED_SUM_SCALE: i16 = 8;
const LIGHTEST_WEIGHT: i16 = -17;
const HEAVIEST_WEIGHT: i16 = 16;
const BYTES_IN_A_LESSON: usize = 32;

#[derive(Default)]
pub struct AudioPrediction {
    channels: [Channel; MOST_CHANNELS],
    latest_change: i16,
}

#[derive(Default)]
struct Channel {
    latest: u8,
    changes: [i16; CHANGES_REMEMBERED],
    weights: [i16; SIGNALS],
    lesson: Lesson,
}

#[derive(Default)]
struct Lesson {
    corrections: [i16; BYTES_IN_A_LESSON],
    signals: [[i16; BYTES_IN_A_LESSON]; SIGNALS],
    bytes: usize,
}

impl AudioPrediction {
    pub fn byte(&mut self, channel: usize, symbol: u8) -> Option<u8> {
        let channel = self.channels.get_mut(channel)?;
        let signals = channel.signals(self.latest_change);
        let byte = channel.predicted(signals).wrapping_sub(symbol);
        channel
            .lesson
            .take_in(signals, symbol, &mut channel.weights);
        self.latest_change = channel.decoded(byte);
        Some(byte)
    }
}

impl Channel {
    const fn signals(&self, latest_change: i16) -> [i16; SIGNALS] {
        let [first, second, third, fourth] = self.changes;
        [
            first,
            first.wrapping_sub(second),
            second.wrapping_sub(third),
            third.wrapping_sub(fourth),
            latest_change,
        ]
    }

    fn predicted(&self, signals: [i16; SIGNALS]) -> u8 {
        let weighted = self
            .weights
            .iter()
            .zip(signals)
            .fold(0i16, |sum, (weight, signal)| {
                sum.wrapping_add(weight.wrapping_mul(signal))
            });
        let [low, _] = weighted.div_euclid(WEIGHTED_SUM_SCALE).to_le_bytes();
        self.latest.wrapping_add(low)
    }

    fn decoded(&mut self, byte: u8) -> i16 {
        let change = i16::from(byte.wrapping_sub(self.latest).cast_signed());
        let [first, second, third, _] = self.changes;
        self.changes = [change, first, second, third];
        self.latest = byte;
        change
    }
}

impl Lesson {
    fn take_in(&mut self, signals: [i16; SIGNALS], symbol: u8, weights: &mut [i16; SIGNALS]) {
        if let Some(correction) = self.corrections.get_mut(self.bytes) {
            *correction = i16::from(symbol.cast_signed()).wrapping_mul(WEIGHTED_SUM_SCALE);
        }
        for (taken, signal) in self.signals.iter_mut().zip(signals) {
            if let Some(taken) = taken.get_mut(self.bytes) {
                *taken = signal;
            }
        }
        self.bytes = self.bytes.saturating_add(1);
        if self.bytes == BYTES_IN_A_LESSON {
            self.bytes = 0;
            self.teach(weights);
        }
    }

    fn teach(&self, weights: &mut [i16; SIGNALS]) {
        let mut nearest = self.distance_from(|_| 0, &self.corrections);
        let mut change = None;
        for (at, signal) in self.signals.iter().enumerate() {
            let own = self.distance_from(|signal| signal, signal);
            if own < nearest {
                nearest = own;
                change = Some((at, -1));
            }
            let negative = self.distance_from(i16::wrapping_neg, signal);
            if negative < nearest {
                nearest = negative;
                change = Some((at, 1));
            }
        }
        if let Some((at, step)) = change
            && let Some(weight) = weights.get_mut(at)
        {
            *weight = weight
                .saturating_add(step)
                .clamp(LIGHTEST_WEIGHT, HEAVIEST_WEIGHT);
        }
    }

    fn distance_from(
        &self,
        candidate: impl Fn(i16) -> i16,
        signal: &[i16; BYTES_IN_A_LESSON],
    ) -> u16 {
        self.corrections
            .iter()
            .zip(signal)
            .fold(0, |distance, (correction, signal)| {
                distance.wrapping_add(correction.abs_diff(candidate(*signal)))
            })
    }
}
