use debar_matching::{Codec, Decoded, DecodingWork, WorkMeter};
use debar_platform::input::InputError;

const BYTES_A_STEP_COUNTS_AS: u64 = 64;
const BYTES_CHARGED_TOGETHER: u64 = 64 * BYTES_A_STEP_COUNTS_AS;

pub struct DecodingTally {
    work: WorkMeter,
    by: Codec,
    uncharged: Decoded,
    held_back: u64,
}

impl DecodingTally {
    pub fn new(work: WorkMeter, by: Codec) -> Self {
        Self {
            work,
            by,
            uncharged: Decoded::default(),
            held_back: 0,
        }
    }

    pub fn charge_from_now_on(&mut self, work: WorkMeter) {
        self.settle();
        self.work = work;
    }

    #[cfg(test)]
    pub const fn uncharged(&self) -> Decoded {
        self.uncharged
    }

    pub fn bytes_taken(&mut self, bytes: u64) -> Result<(), InputError> {
        self.uncharged.bytes_taken = self.uncharged.bytes_taken.saturating_add(bytes);
        self.held_back_by(bytes)
    }

    pub const fn last_bytes_taken(&mut self, bytes: u64) {
        self.uncharged.bytes_taken = self.uncharged.bytes_taken.saturating_add(bytes);
    }

    #[inline]
    pub fn symbol_read(&mut self, code_bits_walked: u32) -> Result<(), InputError> {
        self.uncharged.symbols = self.uncharged.symbols.saturating_add(1);
        self.uncharged.code_bits_walked = self
            .uncharged
            .code_bits_walked
            .saturating_add(u64::from(code_bits_walked));
        self.held_back_by(BYTES_A_STEP_COUNTS_AS)
    }

    #[inline]
    pub fn match_copied(&mut self, copying_runs: u64, bytes: u64) -> Result<(), InputError> {
        self.uncharged.matches = self.uncharged.matches.saturating_add(1);
        self.uncharged.copying_runs = self.uncharged.copying_runs.saturating_add(copying_runs);
        self.uncharged.bytes_made = self.uncharged.bytes_made.saturating_add(bytes);
        self.held_back_by(bytes.saturating_add(BYTES_A_STEP_COUNTS_AS))
    }

    #[inline]
    pub const fn bytes_made(&mut self, bytes: u64) {
        self.uncharged.bytes_made = self.uncharged.bytes_made.saturating_add(bytes);
    }

    pub fn steps_taken(&mut self, steps: Decoded) -> Result<(), InputError> {
        let held_back = steps
            .symbols
            .saturating_add(steps.matches)
            .saturating_add(steps.audio_bytes_predicted)
            .saturating_mul(BYTES_A_STEP_COUNTS_AS)
            .saturating_add(steps.bytes_taken)
            .saturating_add(steps.bytes_made)
            .saturating_add(steps.bytes_searched_for_calls);
        self.uncharged = self.uncharged.and(steps);
        self.held_back_by(held_back)
    }

    pub fn audio_byte_predicted(&mut self) -> Result<(), InputError> {
        self.uncharged.audio_bytes_predicted =
            self.uncharged.audio_bytes_predicted.saturating_add(1);
        self.held_back_by(BYTES_A_STEP_COUNTS_AS)
    }

    pub fn calls_translated(&mut self, calls: u64, bytes_searched: u64) -> Result<(), InputError> {
        self.uncharged.calls_translated = self.uncharged.calls_translated.saturating_add(calls);
        self.uncharged.bytes_searched_for_calls = self
            .uncharged
            .bytes_searched_for_calls
            .saturating_add(bytes_searched);
        self.held_back_by(bytes_searched)
    }

    #[inline]
    fn held_back_by(&mut self, bytes: u64) -> Result<(), InputError> {
        self.held_back = self.held_back.saturating_add(bytes);
        if self.held_back < BYTES_CHARGED_TOGETHER {
            return Ok(());
        }
        self.charge()
    }

    pub fn settle(&mut self) {
        self.held_back = 0;
        self.work.charge_decoding(DecodingWork::Decoded {
            by: self.by,
            decoded: std::mem::take(&mut self.uncharged),
        });
    }

    #[cold]
    #[inline(never)]
    fn charge(&mut self) -> Result<(), InputError> {
        self.held_back = 0;
        self.work
            .charge_decoding_within_the_budget(DecodingWork::Decoded {
                by: self.by,
                decoded: std::mem::take(&mut self.uncharged),
            })
    }
}

impl Drop for DecodingTally {
    fn drop(&mut self) {
        self.settle();
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::{Codec, Decoded, DecodingWork, WorkMeter};
    use debar_platform::input::InputError;

    use super::DecodingTally;

    const MANY: u64 = 64 * 64 * 100;

    const COUNTED_ELSEWHERE: Decoded = Decoded {
        bytes_taken: 1,
        symbols: 2,
        code_bits_walked: 3,
        matches: 4,
        copying_runs: 5,
        bytes_made: 6,
        audio_bytes_predicted: 7,
        bytes_searched_for_calls: 8,
        calls_translated: 9,
    };

    type Step = fn(&mut DecodingTally) -> Result<(), InputError>;

    fn price(decoded: Decoded) -> u64 {
        let work = WorkMeter::unlimited();
        work.charge_decoding(DecodingWork::Decoded {
            by: Codec::Rar,
            decoded,
        });
        work.spent()
    }

    #[test]
    fn each_step_is_tallied_in_every_count_it_adds_to() {
        let steps: [(&str, Step, Decoded); 7] = [
            (
                "bytes taken",
                |tally| tally.bytes_taken(7),
                Decoded {
                    bytes_taken: 7,
                    ..Decoded::default()
                },
            ),
            (
                "a symbol",
                |tally| tally.symbol_read(5),
                Decoded {
                    symbols: 1,
                    code_bits_walked: 5,
                    ..Decoded::default()
                },
            ),
            (
                "a match",
                |tally| tally.match_copied(3, 11),
                Decoded {
                    matches: 1,
                    copying_runs: 3,
                    bytes_made: 11,
                    ..Decoded::default()
                },
            ),
            (
                "bytes made",
                |tally| {
                    tally.bytes_made(9);
                    Ok(())
                },
                Decoded {
                    bytes_made: 9,
                    ..Decoded::default()
                },
            ),
            (
                "an audio byte",
                DecodingTally::audio_byte_predicted,
                Decoded {
                    audio_bytes_predicted: 1,
                    ..Decoded::default()
                },
            ),
            (
                "calls",
                |tally| tally.calls_translated(2, 13),
                Decoded {
                    calls_translated: 2,
                    bytes_searched_for_calls: 13,
                    ..Decoded::default()
                },
            ),
            (
                "steps counted elsewhere",
                |tally| tally.steps_taken(COUNTED_ELSEWHERE),
                COUNTED_ELSEWHERE,
            ),
        ];
        for (name, step, added) in steps {
            let mut tally = DecodingTally::new(WorkMeter::unlimited(), Codec::Rar);
            step(&mut tally).unwrap();
            assert_eq!(tally.uncharged(), added, "{name}");
        }
    }

    const STEPS_HOLDING_A_BATCH_BACK: [(&str, u64, Step); 9] = [
        ("bytes taken one by one", 4096, |tally| tally.bytes_taken(1)),
        ("bytes taken", 1, |tally| tally.bytes_taken(MANY)),
        ("symbols", 64, |tally| tally.symbol_read(20)),
        ("matches", 64, |tally| tally.match_copied(2, 100)),
        ("matches of no bytes", 64, |tally| tally.match_copied(0, 0)),
        ("audio bytes", 64, DecodingTally::audio_byte_predicted),
        ("calls", 1, |tally| tally.calls_translated(100, MANY)),
        ("bytes searched, counted elsewhere", 1, |tally| {
            tally.steps_taken(Decoded {
                bytes_searched_for_calls: MANY,
                ..Decoded::default()
            })
        }),
        ("symbols counted elsewhere", 1, |tally| {
            tally.steps_taken(Decoded {
                symbols: 64,
                ..Decoded::default()
            })
        }),
    ];

    #[test]
    fn a_batch_of_steps_is_charged_while_the_decoding_goes_on() {
        for (name, times, step) in STEPS_HOLDING_A_BATCH_BACK {
            let work = WorkMeter::unlimited();
            let mut tally = DecodingTally::new(work.clone(), Codec::Rar);
            for _ in 0..times {
                step(&mut tally).unwrap();
            }
            assert!(work.spent() > 0, "{name}");
        }
    }

    #[test]
    fn a_batch_the_budget_does_not_cover_is_refused_to_the_decoder() {
        for (name, times, step) in STEPS_HOLDING_A_BATCH_BACK {
            let mut tally = DecodingTally::new(WorkMeter::allowing(0), Codec::Rar);
            let refused = (0..times).map(|_| step(&mut tally)).find(Result::is_err);
            assert!(
                matches!(refused, Some(Err(InputError::WorkSpent))),
                "{name}: {refused:?}"
            );
        }
    }

    #[test]
    fn steps_still_held_back_are_charged_when_the_decoding_ends() {
        let work = WorkMeter::unlimited();
        let mut tally = DecodingTally::new(work.clone(), Codec::Rar);
        tally.bytes_made(MANY);
        tally.match_copied(1000, 640).unwrap();
        let held_back = tally.uncharged();
        assert_eq!(work.spent(), 0);
        drop(tally);
        assert_eq!(work.spent(), price(held_back));
        assert!(work.spent() > 0);
    }
}
