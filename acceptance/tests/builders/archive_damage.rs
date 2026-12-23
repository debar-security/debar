use acceptance::lowercase_hex;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const START: u32 = 0x2545_f491;

const EQUAL_BYTES_BEFORE_A_COUNT: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterACountOfNone {
    ARunStartsAnew,
    TheByteStillCounts,
}

pub struct Numbers(u32);

impl Numbers {
    #[must_use]
    pub const fn from_the_start() -> Self {
        Self(START)
    }

    pub fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        usize::try_from(self.0).unwrap() % bound
    }

    pub fn one_in(&mut self, bound: usize) -> bool {
        self.below(bound) == 0
    }

    pub fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())]
    }

    pub fn contents(&mut self) -> Vec<u8> {
        let length = match self.below(8) {
            0 => 0,
            1 => self.below(9),
            2 => 8_190 + self.below(80),
            3 => 32_768 + self.below(3_000),
            _ => 20 + self.below(2_000),
        };
        let words = self.one_of(&[1, 2, 40]);
        (0..length)
            .map(|at| u8::try_from(usize::from(b' ') + at * (at / words) % words).unwrap())
            .collect()
    }

    pub fn coded_runs(&mut self) -> Vec<u8> {
        let mut coded = Vec::new();
        let mut before = None;
        for _ in 0..=self.below(60) {
            let byte = self.one_of(b"abc");
            let equal = if before == Some(byte) {
                0
            } else {
                self.one_of(&[1, 2, 3, 4, 4])
            };
            coded.extend(std::iter::repeat_n(byte, equal));
            before = Some(byte);
            if equal == EQUAL_BYTES_BEFORE_A_COUNT {
                coded.push(self.one_of(&[0, 0, 1, 5, 250]));
                before = None;
            }
        }
        if self.one_in(3) {
            coded.push(b'd');
            coded.extend([b'e'; EQUAL_BYTES_BEFORE_A_COUNT]);
        }
        coded
    }

    pub fn damage(&mut self, archive: &mut Vec<u8>, from: usize) {
        for _ in 0..self.below(3) {
            let at = from + self.below(archive.len() - from);
            match self.below(6) {
                0 => {
                    archive.remove(at);
                }
                1 => archive.insert(at, archive[at]),
                2 => archive[at] = 0,
                3 => archive[at] = 0xff,
                _ => archive[at] ^= 1 << self.below(8),
            }
        }
        if self.one_in(12) {
            archive.truncate(from + self.below(archive.len() - from));
        }
    }
}

#[must_use]
pub fn contents_of(coded: &[u8], after_a_count_of_none: AfterACountOfNone) -> Vec<u8> {
    let mut contents = Vec::new();
    let mut run = 0;
    let mut before = None;
    for byte in coded {
        if run == EQUAL_BYTES_BEFORE_A_COUNT {
            let again = before.unwrap();
            contents.extend(std::iter::repeat_n(again, usize::from(*byte)));
            let still_counts =
                *byte == 0 && after_a_count_of_none == AfterACountOfNone::TheByteStillCounts;
            run = usize::from(still_counts);
            continue;
        }
        run = if run > 0 && before == Some(*byte) {
            run + 1
        } else {
            1
        };
        before = Some(*byte);
        contents.push(*byte);
    }
    contents
}

pub struct ReadInAll(Sha256);

impl ReadInAll {
    #[must_use]
    pub fn nothing_yet() -> Self {
        Self(Sha256::new())
    }

    pub fn and(&mut self, objects: &[Value], verdict: &Value) {
        for object in objects {
            for told in ["parent", "sha256", "type", "detections", "limits"] {
                self.0.update(object[told].to_string());
            }
        }
        self.0.update(verdict.to_string());
    }

    #[must_use]
    pub fn digest(self) -> String {
        lowercase_hex(&self.0.finalize())
    }
}
