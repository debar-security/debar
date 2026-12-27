use std::iter::once;
use std::ops::RangeInclusive;

use crate::rar::rar3_channels::{ChannelCount, channels_stored_whole, places_of_the_channel};

const BYTES_BETWEEN_STEPS: usize = 32;
const WEIGHTS: RangeInclusive<i32> = -17..=16;
const EIGHTHS_BITS: u32 = 3;

#[derive(Default)]
struct Predictor {
    last: u8,
    changes: [i32; 3],
    weights: [Weight; 3],
    cost_without_a_step: u32,
}

#[derive(Default)]
struct Weight {
    eighths: i32,
    cost_if_lowered: u32,
    cost_if_raised: u32,
}

pub fn audio_decoded(stored: &[u8], samples: &mut [u8], channels: ChannelCount) {
    for (channel, errors) in channels_stored_whole(stored, channels) {
        let mut predictor = Predictor::default();
        let mut places = places_of_the_channel(samples, channel, channels);
        let (first, later) = errors.split_at(errors.len().min(1));
        for errors in once(first).chain(later.chunks(BYTES_BETWEEN_STEPS)) {
            for (error, place) in errors.iter().zip(places.by_ref()) {
                *place = predictor.sample(error.cast_signed());
            }
            predictor.cheapest_step_taken();
        }
    }
}

impl Predictor {
    fn sample(&mut self, error: i8) -> u8 {
        let [last, before, earliest] = self.changes;
        let trends = [
            last,
            last.wrapping_sub(before),
            before.wrapping_sub(earliest),
        ];
        let predicted = self.weights.iter().zip(trends).fold(
            i32::from(self.last) << EIGHTHS_BITS,
            |eighths, (weight, trend)| eighths.wrapping_add(weight.eighths.wrapping_mul(trend)),
        ) >> EIGHTHS_BITS;
        let sample = predicted.to_le_bytes()[0].wrapping_sub(error.cast_unsigned());
        let change = sample.wrapping_sub(self.last).cast_signed();
        self.last = sample;
        self.changes = [i32::from(change), last, before];
        self.costs_counted(i32::from(error) << EIGHTHS_BITS, trends);
        sample
    }

    fn costs_counted(&mut self, error: i32, trends: [i32; 3]) {
        let add = |cost: &mut u32, error: i32| *cost = cost.wrapping_add(error.unsigned_abs());
        add(&mut self.cost_without_a_step, error);
        for (weight, trend) in self.weights.iter_mut().zip(trends) {
            add(&mut weight.cost_if_lowered, error.wrapping_sub(trend));
            add(&mut weight.cost_if_raised, error.wrapping_add(trend));
        }
    }

    fn cheapest_step_taken(&mut self) {
        let cheapest = self
            .weights
            .iter()
            .map(Weight::cheaper_step)
            .fold(self.cost_without_a_step, u32::min);
        if cheapest < self.cost_without_a_step {
            let weight = self
                .weights
                .iter_mut()
                .find(|weight| weight.cheaper_step() == cheapest);
            if let Some(weight) = weight {
                weight.stepped();
            }
        }
        self.cost_without_a_step = 0;
        for weight in &mut self.weights {
            weight.cost_if_lowered = 0;
            weight.cost_if_raised = 0;
        }
    }
}

impl Weight {
    fn cheaper_step(&self) -> u32 {
        self.cost_if_lowered.min(self.cost_if_raised)
    }

    fn stepped(&mut self) {
        let step = if self.cost_if_lowered <= self.cost_if_raised {
            -1
        } else {
            1
        };
        let eighths = self.eighths.saturating_add(step);
        if WEIGHTS.contains(&eighths) {
            self.eighths = eighths;
        }
    }
}
