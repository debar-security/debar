use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::mail::line_decoding::Decoding;
use crate::mail::output::Output;
use crate::mail::stored::LinesGiven;

const POSITION_BITS: u32 = 61;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    AsWritten,
    Base64,
    QuotedPrintable,
    Uuencoded,
    YEnc,
}

#[derive(Debug, Clone, Copy)]
struct Stretch {
    reading_and_start: u64,
    to: u64,
}

pub struct HandedOn {
    stretches: ChargedList<Stretch>,
    whole: bool,
}

impl HandedOn {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            stretches: ChargedList::within(memory),
            whole: true,
        }
    }

    pub fn record(&mut self, output: &Output, given: LinesGiven) {
        let LinesGiven::EveryLine { up_to } = given else {
            return;
        };
        let stretch = match output {
            Output::Lines { lines, decoding } => Stretch {
                reading_and_start: key(reading_of(*decoding), lines.from.position),
                to: up_to.min(lines.to),
            },
            Output::Uudecoded { from } => Stretch {
                reading_and_start: key(Reading::Uuencoded, *from),
                to: up_to,
            },
            Output::Bounce { .. } | Output::TypedBounce { .. } | Output::TextPart { .. } => return,
        };
        self.whole = self.whole && self.stretches.pushed(stretch);
    }

    pub fn sorted(mut self) -> Option<Self> {
        self.stretches
            .sort_by_key(|stretch| stretch.reading_and_start);
        self.whole.then_some(self)
    }

    pub fn reached_from_between(&self, first: u64, last: u64, reading: Reading) -> Option<u64> {
        let stretches = self.stretches.as_slice();
        let from =
            stretches.partition_point(|stretch| stretch.reading_and_start < key(reading, first));
        let to =
            stretches.partition_point(|stretch| stretch.reading_and_start <= key(reading, last));
        stretches
            .get(from..to)?
            .iter()
            .map(|stretch| stretch.to)
            .max()
    }
}

const fn reading_of(decoding: Decoding) -> Reading {
    match decoding {
        Decoding::AsWritten => Reading::AsWritten,
        Decoding::QuotedPrintable => Reading::QuotedPrintable,
        Decoding::Base64 => Reading::Base64,
        Decoding::YEnc => Reading::YEnc,
    }
}

const fn key(reading: Reading, start: u64) -> u64 {
    let reading = match reading {
        Reading::AsWritten => 0u64,
        Reading::Base64 => 1,
        Reading::QuotedPrintable => 2,
        Reading::Uuencoded => 3,
        Reading::YEnc => 4,
    };
    (reading << POSITION_BITS) | (start & ((1 << POSITION_BITS) - 1))
}
