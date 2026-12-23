#![forbid(unsafe_code)]

use debar_platform::widest_vectors::{VectorWork, with_the_widest_vectors};

struct WeightedSums<'numbers> {
    sums: &'numbers mut [f32],
    levels: &'numbers [u8],
    weight: f32,
}

impl VectorWork for WeightedSums<'_> {
    type Outcome = usize;

    #[expect(clippy::inline_always)]
    #[inline(always)]
    fn done(self) -> usize {
        for (sum, level) in self.sums.iter_mut().zip(self.levels) {
            *sum += f32::from(*level) * self.weight;
        }
        self.sums.len()
    }
}

#[test]
fn work_done_with_the_widest_vectors_has_the_outcome_it_has_without_them() {
    let levels: Vec<u8> = (0..=u8::MAX).cycle().take(1_003).collect();
    let (mut widest, mut plain) = (vec![0.1_f32; 1_003], vec![0.1_f32; 1_003]);
    for weight in [0.3_f32, -0.017, 1.000_001] {
        let widened = with_the_widest_vectors(WeightedSums {
            sums: &mut widest,
            levels: &levels,
            weight,
        });
        let done = WeightedSums {
            sums: &mut plain,
            levels: &levels,
            weight,
        }
        .done();
        assert_eq!(widened, done);
    }
    let bits = |sums: &[f32]| sums.iter().map(|sum| sum.to_bits()).collect::<Vec<_>>();
    assert_eq!(bits(&widest), bits(&plain));
}
