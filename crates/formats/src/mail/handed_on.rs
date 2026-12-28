use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::mail::left_out::LeftOut;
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
    texts_given_with_bytes_left_out: ChargedList<u64>,
    whole: bool,
    pub left_out: LeftOut,
}

impl HandedOn {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            stretches: ChargedList::within(memory),
            texts_given_with_bytes_left_out: ChargedList::within(memory),
            whole: true,
            left_out: LeftOut::within(memory),
        }
    }

    pub fn record(&mut self, output: &Output, given: LinesGiven) {
        let LinesGiven::EveryLine { up_to } = given else {
            if let Output::Lines {
                lines,
                decoding: Decoding::AsWritten,
            } = output
            {
                self.whole = self.whole
                    && self
                        .texts_given_with_bytes_left_out
                        .pushed(lines.from.position);
            }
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

    #[must_use]
    pub fn records_left_out(&mut self, output: &Output) -> bool {
        match output {
            Output::Lines { lines, decoding } => {
                self.left_out
                    .noted(lines.from.position, Some(lines.to), reading_of(*decoding))
            }
            Output::Uudecoded { from } => self.left_out.noted(*from, None, Reading::Uuencoded),
            Output::Bounce { .. } | Output::TypedBounce { .. } | Output::TextPart { .. } => false,
        }
    }

    pub fn sorted(mut self) -> Option<Self> {
        self.left_out = self.left_out.sorted();
        self.stretches
            .sort_by_key(|stretch| stretch.reading_and_start);
        self.texts_given_with_bytes_left_out
            .sort_by_key(|start| *start);
        self.whole.then_some(self)
    }

    pub fn a_text_was_given_from(&self, place: u64) -> bool {
        self.texts_given_with_bytes_left_out
            .as_slice()
            .binary_search(&place)
            .is_ok()
            || self
                .reached_from_between(place, place, Reading::AsWritten)
                .is_some()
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
