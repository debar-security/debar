use debar_platform::input::InputError;
use flate2::Crc;

use crate::apple_disk_image::block_table::{Holding, Run};
use crate::object::Object;

const UNITS_TO_JOIN_TWO_SUMS: u64 = 24;
const ZEROS_IN_A_SECTOR: usize = 512;

pub struct PartitionChecksum {
    sum: Crc,
    zeros_doubling_from_a_sector: Vec<Crc>,
}

impl PartitionChecksum {
    pub fn of_nothing() -> Self {
        Self {
            sum: Crc::new(),
            zeros_doubling_from_a_sector: Vec::new(),
        }
    }

    pub fn decoded(&mut self, run: &Run, bytes: &[u8]) {
        if run.holding != Holding::Ignored {
            self.sum.update(bytes);
        }
    }

    pub fn zeros(&mut self, run: &Run, image: &Object<'_>) -> Result<(), InputError> {
        if run.holding == Holding::Ignored {
            return Ok(());
        }
        let mut sectors = run.sectors;
        let mut doubled = 0usize;
        while sectors > 0 {
            image
                .work()
                .charge_within_the_budget(UNITS_TO_JOIN_TWO_SUMS)?;
            if self.zeros_doubling_from_a_sector.len() <= doubled {
                let next = twice(self.zeros_doubling_from_a_sector.last());
                self.zeros_doubling_from_a_sector.push(next);
            }
            if sectors & 1 == 1
                && let Some(zeros) = self.zeros_doubling_from_a_sector.get(doubled)
            {
                self.sum.combine(zeros);
            }
            sectors >>= 1;
            doubled = doubled.saturating_add(1);
        }
        Ok(())
    }

    pub fn value(&self) -> u32 {
        self.sum.sum()
    }
}

fn twice(zeros: Option<&Crc>) -> Crc {
    let mut sum = Crc::new();
    if let Some(zeros) = zeros {
        sum.combine(zeros);
        sum.combine(zeros);
    } else {
        sum.update(&[0u8; ZEROS_IN_A_SECTOR]);
    }
    sum
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    fn run_of(holding: Holding, sectors: u64) -> Run {
        Run {
            holding,
            first_sector: 0,
            sectors,
            offset: 0,
            length: 0,
        }
    }

    #[test]
    fn zeros_counted_in_sectors_sum_to_what_the_zeros_do() {
        let image = Object::held(Vec::new(), WorkMeter::unlimited());
        for sectors in [0u64, 1, 2, 3, 7, 64, 1000, 4095] {
            let mut counted = PartitionChecksum::of_nothing();
            let mut written = PartitionChecksum::of_nothing();
            let zeros = run_of(Holding::Zeros, sectors);
            let stored = run_of(Holding::Stored, 1);
            for sum in [&mut counted, &mut written] {
                sum.decoded(&stored, b"before");
            }
            counted.zeros(&zeros, &image).unwrap();
            written.decoded(&zeros, &vec![0u8; usize::try_from(sectors * 512).unwrap()]);
            for sum in [&mut counted, &mut written] {
                sum.decoded(&stored, b"after");
            }
            assert_eq!(counted.value(), written.value(), "{sectors}");
        }
    }

    #[test]
    fn each_doubling_of_zeros_is_charged() {
        let work = WorkMeter::unlimited();
        let image = Object::held(Vec::new(), work.clone());
        let mut sum = PartitionChecksum::of_nothing();
        sum.zeros(&run_of(Holding::Zeros, u64::from(u32::MAX)), &image)
            .unwrap();
        assert!(work.spent() >= 32 * UNITS_TO_JOIN_TWO_SUMS);
    }

    #[test]
    fn sectors_said_to_be_ignored_are_not_summed() {
        let image = Object::held(Vec::new(), WorkMeter::unlimited());
        let mut sum = PartitionChecksum::of_nothing();
        sum.zeros(&run_of(Holding::Ignored, 9), &image).unwrap();
        sum.decoded(&run_of(Holding::Ignored, 1), &[0u8; 512]);
        assert_eq!(sum.value(), 0);
    }
}
